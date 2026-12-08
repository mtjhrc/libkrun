//! The display backend that owns the guest framebuffer.
//!
//! It keeps one buffer per scanout, publishes every presented frame to the
//! observers, and answers display queries from the same state a window resize
//! writes, so the agent and a window see identical geometry.

use super::{DisplayResize, Frame, FrameEvent, Publisher, SharedState};
use krun::{
    DisplayBackend, DisplayBackendError, DisplayBackendFactory, DisplayInfoWriter, DmabufExport,
    EventRx, Rect, ResourceFormat,
};
use log::trace;
use std::collections::HashMap;
use std::io;
use std::mem::size_of;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::mpsc::sync_channel;

#[derive(Debug, Copy, Clone)]
pub enum PhysicalSize {
    Dpi(u32),
    DimensionsMillimeters(u16, u16),
}

/// The properties of one display the factory reports.
#[derive(Debug, Copy, Clone)]
pub struct DisplaySettings {
    pub width: u32,
    pub height: u32,
    pub refresh_rate: Option<u32>,
    pub physical_size: Option<PhysicalSize>,
}

/// Every supported [`ResourceFormat`] is 32 bits per pixel.
const BYTES_PER_PIXEL: usize = 4;

struct Scanout {
    width: u32,
    height: u32,
    format: ResourceFormat,
    /// The size of the dmabuf currently attached, when one is.
    dmabuf: Option<(u32, u32)>,
}

/// A buffer handed out by `alloc_frame`.
///
/// Each live frame owns its pixels: the contract lets several frames be alive at
/// once, so a single per-scanout buffer would let one frame overwrite another.
struct FrameState {
    scanout_id: u32,
    pixels: Vec<u8>,
}

/// The authoritative display backend.
pub struct AgentDisplay {
    displays: Arc<[DisplaySettings]>,
    resize: Arc<DisplayResize>,
    publisher: Publisher,
    shared: Arc<SharedState>,
    scanouts: [Option<Scanout>; super::MAX_SCANOUTS],
    frames: HashMap<u32, FrameState>,
    next_frame_id: u32,
    next_dmabuf_id: u32,
    /// Imported dmabufs, by id, with the size the vertex stage reported.
    dmabufs: HashMap<u32, (u32, u32)>,
}

/// Creates the [`AgentDisplay`] the GPU device drives, and hands out the state
/// its observers read.
///
/// `DisplayBackendFactory` is `Send`, and the parts are all `Arc`s, so the same
/// factory serves both the device and any observer that needs geometry.
pub struct AgentDisplayFactory {
    displays: Arc<[DisplaySettings]>,
    resize: Arc<DisplayResize>,
    publisher: Publisher,
    shared: Arc<SharedState>,
}

impl AgentDisplayFactory {
    pub fn new(displays: Vec<DisplaySettings>) -> io::Result<Self> {
        let displays: Arc<[DisplaySettings]> = displays.into();
        let resize = Arc::new(DisplayResize::new()?);
        let shared = Arc::new(SharedState::new(displays.clone(), resize.clone()));
        Ok(Self {
            displays,
            resize,
            publisher: Publisher::new(),
            shared,
        })
    }

    pub fn resize(&self) -> Arc<DisplayResize> {
        self.resize.clone()
    }

    pub fn publisher(&self) -> Publisher {
        self.publisher.clone()
    }

    /// Registers an observer that receives every frame from now on.
    pub fn observe(&self, sink: utils::pollable_channel::PollableChannelSender<FrameEvent>) {
        self.publisher.add_observer(sink);
    }

    pub fn shared(&self) -> Arc<SharedState> {
        self.shared.clone()
    }
}

impl DisplayBackendFactory for AgentDisplayFactory {
    type Instance = AgentDisplay;

    fn display_count(&self) -> u32 {
        self.displays.len() as u32
    }

    fn create(&mut self) -> Result<AgentDisplay, DisplayBackendError> {
        Ok(AgentDisplay {
            displays: self.displays.clone(),
            resize: self.resize.clone(),
            publisher: self.publisher.clone(),
            shared: self.shared.clone(),
            scanouts: Default::default(),
            frames: HashMap::new(),
            next_frame_id: 1,
            next_dmabuf_id: 1,
            dmabufs: HashMap::new(),
        })
    }
}

impl DisplayBackend for AgentDisplay {
    fn display_info(
        &mut self,
        index: u32,
        mut info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        let display = self
            .displays
            .get(index as usize)
            .ok_or(DisplayBackendError::InvalidParam)?;
        let (width, height) = self
            .resize
            .size(index as usize)
            .unwrap_or((display.width, display.height));
        info.size(width, height);
        if let Some(refresh_rate) = display.refresh_rate {
            info.refresh_rate(refresh_rate);
        }
        match display.physical_size {
            None => {}
            Some(PhysicalSize::Dpi(dpi)) => info.dpi(dpi),
            Some(PhysicalSize::DimensionsMillimeters(width_mm, height_mm)) => {
                info.physical_size(width_mm, height_mm)
            }
        }
        Ok(())
    }

    fn display_change_event(&self) -> Result<EventRx<'_>, DisplayBackendError> {
        Ok(EventRx::from_fd(self.resize.as_fd(), size_of::<u64>(), 0))
    }

    fn configure_scanout(
        &mut self,
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        trace!("configure scanout {scanout_id}: {width}x{height} {format:?}");
        let dmabuf = self.scanouts[scanout_id as usize]
            .as_ref()
            .and_then(|scanout| scanout.dmabuf);
        self.scanouts[scanout_id as usize] = Some(Scanout {
            width,
            height,
            format,
            dmabuf,
        });
        self.shared.configured(
            scanout_id,
            super::ScanoutGeometry {
                display_width,
                display_height,
                width,
                height,
                format,
            },
        );
        self.publisher.publish(&FrameEvent::ConfigureScanout {
            scanout_id,
            display_width,
            display_height,
            width,
            height,
            format,
        });
        Ok(())
    }

    fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError> {
        trace!("disable scanout {scanout_id}");
        self.scanouts[scanout_id as usize] = None;
        self.shared.disabled(scanout_id);
        self.publisher
            .publish(&FrameEvent::DisableScanout { scanout_id });
        Ok(())
    }

    fn alloc_frame(&mut self, scanout_id: u32) -> Result<u32, DisplayBackendError> {
        let Some(scanout) = &self.scanouts[scanout_id as usize] else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };
        let len = scanout.width as usize * scanout.height as usize * BYTES_PER_PIXEL;

        let frame_id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        self.frames.insert(
            frame_id,
            FrameState {
                scanout_id,
                pixels: vec![0; len],
            },
        );
        Ok(frame_id)
    }

    fn frame_buffer(&mut self, frame_id: u32) -> Result<&mut [u8], DisplayBackendError> {
        self.frames
            .get_mut(&frame_id)
            .map(|frame| frame.pixels.as_mut_slice())
            .ok_or(DisplayBackendError::InvalidParam)
    }

    fn present_frame(
        &mut self,
        scanout_id: u32,
        frame_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let state = self
            .frames
            .remove(&frame_id)
            .ok_or(DisplayBackendError::InvalidParam)?;
        if state.scanout_id != scanout_id {
            return Err(DisplayBackendError::InvalidScanoutId);
        }
        let Some(scanout) = &self.scanouts[scanout_id as usize] else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };

        let mut frame = Frame {
            scanout_id,
            width: scanout.width,
            height: scanout.height,
            format: scanout.format,
            pixels: Arc::from(state.pixels),
            damage: damage_area.copied(),
            seq: 0,
        };
        self.shared.presented(&mut frame);
        self.publisher.publish(&FrameEvent::UpdateScanout(frame));
        Ok(())
    }

    fn discard_frame(&mut self, frame_id: u32) {
        self.frames.remove(&frame_id);
    }

    fn import_dmabuf(&mut self, dmabuf: &DmabufExport) -> Result<u32, DisplayBackendError> {
        let dmabuf_id = self.next_dmabuf_id;
        self.next_dmabuf_id = self.next_dmabuf_id.wrapping_add(1);
        self.dmabufs
            .insert(dmabuf_id, (dmabuf.width, dmabuf.height));
        self.publisher.publish(&FrameEvent::ImportDmabuf {
            dmabuf_id,
            dmabuf_export: *dmabuf,
        });
        Ok(dmabuf_id)
    }

    fn unref_dmabuf(&mut self, dmabuf_id: u32) -> Result<(), DisplayBackendError> {
        self.dmabufs.remove(&dmabuf_id);
        self.publisher
            .publish(&FrameEvent::UnrefDmabuf { dmabuf_id });
        Ok(())
    }

    fn configure_scanout_dmabuf(
        &mut self,
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        dmabuf_id: u32,
        _src_rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let Some(&(width, height)) = self.dmabufs.get(&dmabuf_id) else {
            return Err(DisplayBackendError::InvalidParam);
        };
        let scanout = self.scanouts[scanout_id as usize].get_or_insert(Scanout {
            width,
            height,
            format: ResourceFormat::BlueGreenRedAlpha,
            dmabuf: None,
        });
        scanout.dmabuf = Some((width, height));
        self.publisher.publish(&FrameEvent::ConfigureScanoutDmabuf {
            scanout_id,
            display_width,
            display_height,
            dmabuf_id,
        });
        Ok(())
    }

    fn present_dmabuf(
        &mut self,
        scanout_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let Some(scanout) = &self.scanouts[scanout_id as usize] else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };
        let Some((width, height)) = scanout.dmabuf else {
            return Err(DisplayBackendError::InvalidScanoutId);
        };

        self.shared.presented_dmabuf(scanout_id, width, height);

        // A dmabuf needs no CPU copy, but an observer has to build its texture
        // before the producer reuses the buffer, so wait for its verdict.
        let (response, wait) = sync_channel(0);
        self.publisher.publish(&FrameEvent::UpdateScanoutDmabuf {
            scanout_id,
            damage: damage_area.copied(),
            response: Arc::new(response),
        });
        match wait.recv() {
            Ok(true) => Ok(()),
            Ok(false) => Err(DisplayBackendError::InternalError),
            Err(_) => {
                // No observer is rendering, which is fine headless.
                if self.publisher.has_observers() {
                    Err(DisplayBackendError::InternalError)
                } else {
                    Ok(())
                }
            }
        }
    }
}
