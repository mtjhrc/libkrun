//! The frame stream the backend publishes, and the state observers read.

use crate::MAX_SCANOUTS;
use crate::display::DisplaySettings;
use krun::{DmabufExport, Rect, ResourceFormat};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc::SyncSender};
use std::time::{Duration, Instant};
use utils::eventfd::{EFD_NONBLOCK, EventFd};
use utils::pollable_channel::PollableChannelSender;

/// One presented frame, in the guest's [`ResourceFormat`].
#[derive(Debug, Clone)]
pub struct Frame {
    pub scanout_id: u32,
    pub width: u32,
    pub height: u32,
    pub format: ResourceFormat,
    pub pixels: Arc<[u8]>,
    pub damage: Option<Rect>,
    /// Monotonic index of this frame among all frames presented so far.
    pub seq: u64,
}

/// What a scanout is currently filled from.
#[derive(Debug, Clone)]
pub enum FrameSource {
    /// Nothing has been presented yet.
    Empty,
    /// A CPU-side frame the agent can read.
    Pixels(Arc<Frame>),
    /// A dmabuf the observer imports; the agent cannot read its pixels.
    Dmabuf { width: u32, height: u32 },
}

/// An event an observer renders.
#[derive(Debug, Clone)]
pub enum FrameEvent {
    ConfigureScanout {
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    },
    DisableScanout {
        scanout_id: u32,
    },
    UpdateScanout(Frame),
    /// A dmabuf the observer takes ownership of until `UnrefDmabuf`.
    ImportDmabuf {
        dmabuf_id: u32,
        dmabuf_export: DmabufExport,
    },
    UnrefDmabuf {
        dmabuf_id: u32,
    },
    ConfigureScanoutDmabuf {
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        dmabuf_id: u32,
    },
    /// Signals whether the observer could build the texture, not whether it
    /// painted.
    UpdateScanoutDmabuf {
        scanout_id: u32,
        damage: Option<Rect>,
        response: Arc<SyncSender<bool>>,
    },
}

/// Copies an event to every registered observer, dropping observers that are
/// gone. A publisher with no observers is a no-op.
#[derive(Clone, Default)]
pub struct Publisher {
    sinks: Arc<Mutex<Vec<PollableChannelSender<FrameEvent>>>>,
}

impl Publisher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_observer(&self, sink: PollableChannelSender<FrameEvent>) {
        self.sinks.lock().unwrap().push(sink);
    }

    pub fn has_observers(&self) -> bool {
        !self.sinks.lock().unwrap().is_empty()
    }

    pub fn publish(&self, event: &FrameEvent) {
        let mut sinks = self.sinks.lock().unwrap();
        sinks.retain(|sink| sink.send(event.clone()).is_ok());
    }
}

/// The union of the damage reported since the last successful `wait_idle`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Damage(pub Option<Rect>);

impl Damage {
    fn merge(&mut self, rect: Option<Rect>) {
        let Some(rect) = rect else {
            return;
        };
        self.0 = Some(match self.0 {
            None => rect,
            Some(current) => {
                let x = current.x.min(rect.x);
                let y = current.y.min(rect.y);
                let right = (current.x + current.width).max(rect.x + rect.width);
                let bottom = (current.y + current.height).max(rect.y + rect.height);
                Rect {
                    x,
                    y,
                    width: right - x,
                    height: bottom - y,
                }
            }
        });
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IdleResult {
    /// Frames presented in total so far.
    pub frames: u64,
    /// Sequence number of the newest presented frame.
    pub seq: u64,
    /// Damage collected while settling.
    pub damage: Damage,
    /// Set when the display never settled within the time limit.
    pub timed_out: bool,
}

/// The geometry the guest actually configured for a scanout.
#[derive(Debug, Clone, Copy)]
pub struct ScanoutGeometry {
    /// The mode the guest was offered.
    pub display_width: u32,
    pub display_height: u32,
    /// The framebuffer the guest programs, which may be smaller.
    pub width: u32,
    pub height: u32,
    pub format: ResourceFormat,
}

struct State {
    frames: [FrameSource; MAX_SCANOUTS],
    scanouts: [Option<ScanoutGeometry>; MAX_SCANOUTS],
    damage: Damage,
    seq: u64,
    last_present: Instant,
}

/// The framebuffer and counters every observer reads.
///
/// The display backend writes here; the agent socket and the window read from
/// it. Screenshots always come from this buffer, never from a window.
pub struct SharedState {
    state: Mutex<State>,
    settled: Condvar,
    displays: Arc<[DisplaySettings]>,
    resize: Arc<DisplayResize>,
    frames_total: AtomicU64,
}

impl SharedState {
    pub fn new(displays: Arc<[DisplaySettings]>, resize: Arc<DisplayResize>) -> Self {
        Self {
            state: Mutex::new(State {
                frames: std::array::from_fn(|_| FrameSource::Empty),
                scanouts: [None; MAX_SCANOUTS],
                damage: Damage::default(),
                seq: 0,
                last_present: Instant::now(),
            }),
            settled: Condvar::new(),
            displays,
            resize,
            frames_total: AtomicU64::new(0),
        }
    }

    pub fn displays(&self) -> &[DisplaySettings] {
        &self.displays
    }

    pub fn resize(&self) -> Arc<DisplayResize> {
        self.resize.clone()
    }

    /// What `scanout_id` is currently filled from.
    pub fn source(&self, scanout_id: u32) -> FrameSource {
        if scanout_id as usize >= MAX_SCANOUTS {
            return FrameSource::Empty;
        }
        self.state.lock().unwrap().frames[scanout_id as usize].clone()
    }

    /// The newest CPU-side frame of `scanout_id`.
    pub fn frame(&self, scanout_id: u32) -> Option<Arc<Frame>> {
        match self.source(scanout_id) {
            FrameSource::Pixels(frame) => Some(frame),
            FrameSource::Empty | FrameSource::Dmabuf { .. } => None,
        }
    }

    /// What the guest last configured for `scanout_id`, if anything.
    ///
    /// Distinct from the size a window or a resize request asks for: the guest
    /// decides which offered mode to program, so only this says what is really
    /// being scanned out.
    pub fn scanout(&self, scanout_id: u32) -> Option<ScanoutGeometry> {
        if scanout_id as usize >= MAX_SCANOUTS {
            return None;
        }
        self.state.lock().unwrap().scanouts[scanout_id as usize]
    }

    pub(crate) fn configured(&self, scanout_id: u32, geometry: ScanoutGeometry) {
        self.state.lock().unwrap().scanouts[scanout_id as usize] = Some(geometry);
    }

    pub fn frames_total(&self) -> u64 {
        self.frames_total.load(Ordering::SeqCst)
    }

    pub fn seq(&self) -> u64 {
        self.state.lock().unwrap().seq
    }

    pub fn damage(&self) -> Damage {
        self.state.lock().unwrap().damage
    }

    pub(crate) fn presented(&self, frame: &mut Frame) {
        let mut state = self.state.lock().unwrap();
        state.seq += 1;
        frame.seq = state.seq;
        let mut damage = state.damage;
        damage.merge(frame.damage);
        state.damage = damage;
        state.frames[frame.scanout_id as usize] = FrameSource::Pixels(Arc::new(frame.clone()));
        state.last_present = Instant::now();
        self.frames_total.fetch_add(1, Ordering::SeqCst);
        drop(state);
        self.settled.notify_all();
    }

    /// Records that `scanout_id` now shows a dmabuf.
    ///
    /// A dmabuf has no readable pixels here, so a screenshot reports the
    /// absence rather than serving a stale CPU frame.
    pub(crate) fn presented_dmabuf(&self, scanout_id: u32, width: u32, height: u32) {
        let mut state = self.state.lock().unwrap();
        state.seq += 1;
        state.frames[scanout_id as usize] = FrameSource::Dmabuf { width, height };
        state.last_present = Instant::now();
        self.frames_total.fetch_add(1, Ordering::SeqCst);
        drop(state);
        self.settled.notify_all();
    }

    pub(crate) fn disabled(&self, scanout_id: u32) {
        let mut state = self.state.lock().unwrap();
        state.frames[scanout_id as usize] = FrameSource::Empty;
        state.scanouts[scanout_id as usize] = None;
        drop(state);
        self.settled.notify_all();
    }

    /// Waits until no frame has been presented for `quiet`.
    ///
    /// With `require_new`, a frame newer than `min_seq` must also arrive first,
    /// so a caller that just injected input cannot mistake the old screen for
    /// the result. Returns `timed_out` instead of failing.
    pub fn wait_idle(
        &self,
        min_seq: u64,
        require_new: bool,
        quiet: Duration,
        max: Duration,
    ) -> IdleResult {
        let deadline = Instant::now() + max;
        let mut state = self.state.lock().unwrap();
        let mut timed_out = true;
        loop {
            let now = Instant::now();
            let has_new = state.seq > min_seq || !require_new;
            if has_new && now.duration_since(state.last_present) >= quiet {
                timed_out = false;
                break;
            }
            if now >= deadline {
                break;
            }
            let wake_at = (state.last_present + quiet).min(deadline);
            let wait = wake_at.saturating_duration_since(now);
            state = self.settled.wait_timeout(state, wait).unwrap().0;
        }
        let result = IdleResult {
            frames: self.frames_total.load(Ordering::SeqCst),
            seq: state.seq,
            damage: state.damage,
            timed_out,
        };
        if !timed_out {
            state.damage = Damage::default();
        }
        result
    }
}

/// The current size an observer reports for each display, and the descriptor
/// the GPU device watches for changes.
pub struct DisplayResize {
    sizes: Mutex<[Option<(u32, u32)>; MAX_SCANOUTS]>,
    changed: EventFd,
}

impl DisplayResize {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            sizes: Mutex::default(),
            changed: EventFd::new(EFD_NONBLOCK)?,
        })
    }

    pub fn set_size(&self, scanout_id: u32, width: u32, height: u32) -> io::Result<()> {
        if scanout_id as usize >= MAX_SCANOUTS || width == 0 || height == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("scanout {scanout_id} cannot be {width}x{height}"),
            ));
        }
        let mut sizes = self.sizes.lock().unwrap();
        let size = &mut sizes[scanout_id as usize];
        if *size == Some((width, height)) {
            return Ok(());
        }

        if let Err(error) = self.changed.write(1)
            && error.kind() != io::ErrorKind::WouldBlock
        {
            return Err(error);
        }
        // A query woken by the event takes the same lock.
        *size = Some((width, height));
        Ok(())
    }

    pub fn size(&self, index: usize) -> Option<(u32, u32)> {
        self.sizes.lock().unwrap()[index]
    }
}

impl AsFd for DisplayResize {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        // SAFETY: self.changed owns the descriptor for the lifetime of self.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(self.changed.as_raw_fd()) }
    }
}
