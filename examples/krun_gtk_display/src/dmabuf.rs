//! A dmabuf imported into the window, kept alive until the guest releases it.
//!
//! The backend transfers ownership of the planes' file descriptors with
//! `import_dmabuf`, so the window is the only thing closing them.

use krun::DmabufExport;
use std::ops::Deref;
use std::sync::Arc;

/// The planes named by `n_planes`, in order.
pub fn planes(export: &DmabufExport) -> impl Iterator<Item = &krun::DmabufPlane> {
    let n_planes = (export.n_planes as usize).min(export.planes.len());
    export.planes[..n_planes].iter()
}

struct Inner(DmabufExport);

impl Drop for Inner {
    fn drop(&mut self) {
        for plane in planes(&self.0) {
            // SAFETY: import_dmabuf handed ownership of these descriptors to the
            // window, and nothing else closes them.
            unsafe { libc::close(plane.fd) };
        }
    }
}

#[derive(Clone)]
pub struct SharedDmabuf(Arc<Inner>);

impl SharedDmabuf {
    /// Takes ownership of the export's descriptors.
    ///
    /// Returns an error, leaving the descriptors with the caller, when a plane
    /// names no valid descriptor.
    pub fn new(export: DmabufExport) -> Result<Self, &'static str> {
        if planes(&export).any(|plane| plane.fd < 0) {
            return Err("dmabuf plane has no file descriptor");
        }
        Ok(Self(Arc::new(Inner(export))))
    }
}

impl Deref for SharedDmabuf {
    type Target = DmabufExport;
    fn deref(&self) -> &Self::Target {
        &self.0.0
    }
}
