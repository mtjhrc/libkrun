//! Display backend traits and values for libkrun.
//!
//! A display backend receives scanout configuration and guest framebuffer
//! contents from the GPU devices. Two transports are supported and a backend
//! implements whichever ones it can serve:
//!
//! * CPU framebuffer: [`DisplayBackendImpl::configure_scanout`] followed by
//!   [`DisplayBackendImpl::alloc_frame`] / [`DisplayBackendImpl::frame_buffer`]
//!   / [`DisplayBackendImpl::present_frame`]. Required, because every device
//!   falls back to this path.
//! * DMABUF: [`DisplayBackendImpl::import_dmabuf`] and friends. Defaulted to
//!   `MethodNotSupported`, so a CPU-only backend implements nothing extra.
//!
//! Several frames and several imported dmabufs may be alive at once; they are
//! identified by the [`Frame`] and dmabuf ids the backend hands out.
//!
//! The backend also describes the displays: the factory says how many there
//! are, and the device asks the instance for each one's properties with
//! [`DisplayBackendImpl::display_info`].

use thiserror::Error;

mod info;

pub use info::{DisplayInfo, DisplayInfoEdid, EdidParams, PhysicalSize};
// Re-exports the definition-site helpers of `DisplayInfoWriter`, which ffier's
// metadata names by this crate's root, so libkrun can register it.
#[ffier::reexport]
pub use info::DisplayInfoWriter;

/// Errors a display backend reports to its consumer.
#[derive(Error, Debug, ffier::FfiError)]
#[non_exhaustive]
pub enum DisplayBackendError {
    #[error("Backend implementation error")]
    #[ffier(code = 1)]
    InternalError,
    #[error("Method not supported")]
    #[ffier(code = 2)]
    MethodNotSupported,
    #[error("Invalid scanout id")]
    #[ffier(code = 3)]
    InvalidScanoutId,
    #[error("Invalid parameter")]
    #[ffier(code = 4)]
    InvalidParam,
    #[error("Maximum number of buffers has been allocated")]
    #[ffier(code = 5)]
    OutOfBuffers,
}

/// Pixel format of a scanout, using the virtio-gpu wire values so the device
/// can forward a negotiated format without a translation table.
///
/// The variants spell the channel order in words because the C generator splits
/// consecutive capitals into separate words, which would turn `BGRA` into
/// `B_G_R_A`.
#[ffier::export]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ResourceFormat {
    BlueGreenRedAlpha = 1,
    BlueGreenRedPad = 2,
    AlphaRedGreenBlue = 3,
    PadRedGreenBlue = 4,
    RedGreenBlueAlpha = 67,
    PadBlueGreenRed = 68,
    AlphaBlueGreenRed = 121,
    RedGreenBluePad = 134,
}

impl ResourceFormat {
    pub const BYTES_PER_PIXEL: usize = 4;
}

impl TryFrom<u32> for ResourceFormat {
    type Error = ();

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::BlueGreenRedAlpha),
            2 => Ok(Self::BlueGreenRedPad),
            3 => Ok(Self::AlphaRedGreenBlue),
            4 => Ok(Self::PadRedGreenBlue),
            67 => Ok(Self::RedGreenBlueAlpha),
            68 => Ok(Self::PadBlueGreenRed),
            121 => Ok(Self::AlphaBlueGreenRed),
            134 => Ok(Self::RedGreenBluePad),
            _ => Err(()),
        }
    }
}

impl From<ResourceFormat> for u32 {
    fn from(value: ResourceFormat) -> Self {
        value as u32
    }
}

/// A rectangle in pixels.
#[ffier::export]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Identifies a frame handed out by [`DisplayBackendImpl::alloc_frame`].
///
/// The id is opaque to the consumer and only meaningful to the backend that
/// produced it. It stays valid until the frame is presented or discarded.
#[ffier::export]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Frame {
    pub id: u32,
}

/// Geometry of one dmabuf plane.
///
/// `fd` is a host file descriptor. [`DisplayBackendImpl::import_dmabuf`] takes
/// ownership of every fd named by [`DmabufExport::n_planes`] when it succeeds,
/// and leaves them with the caller when it fails.
#[ffier::export]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DmabufPlane {
    pub fd: i32,
    pub stride: u32,
    pub offset: u32,
}

/// A dmabuf export descriptor.
///
/// Four planes are carried inline, matching the kernel's limit, and
/// [`DmabufExport::n_planes`] says how many are meaningful. The `fd` of an
/// unused plane is -1.
#[ffier::export]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct DmabufExport {
    pub planes: [DmabufPlane; 4],
    pub n_planes: u32,
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
    pub modifier: u64,
}

impl DmabufExport {
    /// The planes named by [`DmabufExport::n_planes`], in order.
    pub fn planes(&self) -> impl Iterator<Item = &DmabufPlane> {
        let n_planes = (self.n_planes as usize).min(self.planes.len());
        self.planes[..n_planes].iter()
    }
}

/// Operations a display backend can implement.
///
/// The CPU framebuffer methods are required: every consumer can fall back to
/// them, and a missing slot is a contract violation rather than a capability
/// gap. The DMABUF methods are optional and default to
/// [`DisplayBackendError::MethodNotSupported`]; a backend that serves only
/// zero-copy scanouts still has to reject the CPU path explicitly.
#[ffier::export]
pub trait DisplayBackendImpl: Send {
    /// Describes display `index`, one of the
    /// [`DisplayBackendFactory::display_count`] displays, through `info`.
    ///
    /// An error, or leaving the size unset, reports the display as
    /// disconnected. `info` is valid only during this call; a C implementation
    /// releases it with `krun_display_info_writer_destroy` before returning.
    #[ffier(index = 0)]
    fn display_info(
        &mut self,
        index: u32,
        info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError>;

    /// Configures or reconfigures a scanout.
    ///
    /// `width` and `height` describe the scanout, `display_width` and
    /// `display_height` the display's preferred mode.
    #[ffier(index = 1)]
    fn configure_scanout(
        &mut self,
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError>;

    /// Disables a scanout and releases any state attached to it.
    #[ffier(index = 2)]
    fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError>;

    /// Allocates a frame for `scanout_id`.
    #[ffier(index = 3)]
    fn alloc_frame(&mut self, scanout_id: u32) -> Result<Frame, DisplayBackendError>;

    /// Returns the writable buffer of `frame`.
    ///
    /// The returned buffer stays exclusively borrowed by the caller until the
    /// frame is presented or discarded.
    #[ffier(index = 4)]
    fn frame_buffer(&mut self, frame: Frame) -> Result<&mut [u8], DisplayBackendError>;

    /// Presents `frame` on `scanout_id` and releases it.
    ///
    /// The frame's buffer must not be written after this call.
    #[ffier(index = 5)]
    fn present_frame(
        &mut self,
        scanout_id: u32,
        frame: Frame,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError>;

    /// Releases `frame` without presenting it.
    ///
    /// The consumer calls this when filling a frame failed, so the backend can
    /// recycle the buffer instead of leaking it. Doing nothing is sound: an
    /// unreleased frame is reclaimed on the next allocation for that scanout or
    /// when the backend is dropped.
    #[ffier(index = 6)]
    fn discard_frame(&mut self, _frame: Frame) {}

    /// Imports a dmabuf and returns an id that stays valid until
    /// [`DisplayBackendImpl::unref_dmabuf`].
    ///
    /// Several imports may be alive at once. Ownership of the fds named by
    /// `dmabuf.n_planes` transfers only when the import succeeds; on error the
    /// caller keeps them and closes them itself.
    #[ffier(index = 7)]
    fn import_dmabuf(&mut self, dmabuf: &DmabufExport) -> Result<u32, DisplayBackendError> {
        let _ = dmabuf;
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Releases an imported dmabuf.
    #[ffier(index = 8)]
    fn unref_dmabuf(&mut self, dmabuf_id: u32) -> Result<(), DisplayBackendError> {
        let _ = dmabuf_id;
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Attaches an imported dmabuf to a scanout.
    #[ffier(index = 9)]
    fn configure_scanout_dmabuf(
        &mut self,
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        dmabuf_id: u32,
        src_rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let _ = (
            scanout_id,
            display_width,
            display_height,
            dmabuf_id,
            src_rect,
        );
        Err(DisplayBackendError::MethodNotSupported)
    }

    /// Presents the dmabuf currently attached to `scanout_id`.
    #[ffier(index = 10)]
    fn present_dmabuf(
        &mut self,
        scanout_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        let _ = (scanout_id, damage_area);
        Err(DisplayBackendError::MethodNotSupported)
    }
}

/// An instantiated display backend.
///
/// Created by a [`DisplayBackendFactory`] and used by the GPU device. Methods
/// are never called concurrently: the instance lives on the device's own
/// thread, so it only needs to be `Send`, not `Sync`.
#[ffier::export(send)]
impl DisplayBackendInstance {
    pub fn new(backend: impl DisplayBackendImpl + 'static) -> Self {
        Self(Box::new(backend))
    }

    pub fn display_info(
        &mut self,
        index: u32,
        info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        self.0.display_info(index, info)
    }

    pub fn configure_scanout(
        &mut self,
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        self.0.configure_scanout(
            scanout_id,
            display_width,
            display_height,
            width,
            height,
            format,
        )
    }

    pub fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError> {
        self.0.disable_scanout(scanout_id)
    }

    pub fn alloc_frame(&mut self, scanout_id: u32) -> Result<Frame, DisplayBackendError> {
        self.0.alloc_frame(scanout_id)
    }

    pub fn frame_buffer(&mut self, frame: Frame) -> Result<&mut [u8], DisplayBackendError> {
        self.0.frame_buffer(frame)
    }

    pub fn present_frame(
        &mut self,
        scanout_id: u32,
        frame: Frame,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        self.0.present_frame(scanout_id, frame, damage_area)
    }

    pub fn discard_frame(&mut self, frame: Frame) {
        self.0.discard_frame(frame)
    }

    pub fn import_dmabuf(&mut self, dmabuf: &DmabufExport) -> Result<u32, DisplayBackendError> {
        self.0.import_dmabuf(dmabuf)
    }

    pub fn unref_dmabuf(&mut self, dmabuf_id: u32) -> Result<(), DisplayBackendError> {
        self.0.unref_dmabuf(dmabuf_id)
    }

    pub fn configure_scanout_dmabuf(
        &mut self,
        scanout_id: u32,
        display_width: u32,
        display_height: u32,
        dmabuf_id: u32,
        src_rect: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        self.0.configure_scanout_dmabuf(
            scanout_id,
            display_width,
            display_height,
            dmabuf_id,
            src_rect,
        )
    }

    pub fn present_dmabuf(
        &mut self,
        scanout_id: u32,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        self.0.present_dmabuf(scanout_id, damage_area)
    }
}

pub struct DisplayBackendInstance(Box<dyn DisplayBackendImpl>);

/// Builds [`DisplayBackendInstance`]s.
///
/// The consumer calls [`DisplayBackendFactory::create`] on the thread that will
/// drive the instance, so a backend may hold thread-affine state.
#[ffier::export]
pub trait DisplayBackendFactory: Send {
    /// The number of displays, at most 16.
    ///
    /// The device reads this once, before creating the instance, because the
    /// guest sees the count as a fixed property of the GPU.
    #[ffier(index = 0)]
    fn display_count(&self) -> u32;

    #[ffier(index = 1)]
    fn create(&mut self) -> Result<DisplayBackendInstance, DisplayBackendError>;
}
