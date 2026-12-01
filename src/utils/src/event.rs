// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Readiness notifications for device backends.
//!
//! A backend that produces data asynchronously — input events, display
//! configuration changes — hands the device an [`EventRx`] to wait on. The
//! device only ever *listens*: it observes that the event fired and re-reads
//! whatever state the backend owns.
//!
//! # Ownership of the signal
//!
//! Whoever constructed the `EventRx` from a descriptor is responsible for
//! disarming it. A consumer of this type has no way to know what the
//! descriptor is — a pipe, an eventfd, some platform-specific equivalent — nor
//! how much to read from it or what to do with the result. A consumer must
//! therefore only wait for readiness and never drain it.
//!
//! # Future shapes
//!
//! Today the only constructor wraps an already-readable descriptor. Later this
//! type may also wrap platform-specific readiness mechanisms that are not
//! descriptors at all, and a paired signalling side may be added so that a
//! producer can create both ends itself.

use std::os::fd::{AsFd, BorrowedFd};

/// A readiness notification that a device backend exposes to its consumer.
///
/// Constructed by the backend from a descriptor it owns; the consumer waits for
/// it to become readable. See the module documentation for the disarming
/// contract.
#[derive(Debug, Clone, Copy)]
pub struct EventRx<'a>(BorrowedFd<'a>);

#[cfg_attr(feature = "ffi", ffier::export(covariant('a), cfg = "unix"))]
#[cfg_attr(not(feature = "ffi"), cfg(unix))]
impl<'a> EventRx<'a> {
    /// Wraps a descriptor that becomes readable when the event fires.
    ///
    /// The descriptor must stay open for as long as the returned value is used.
    /// This does not transfer ownership: the caller remains responsible for the
    /// descriptor, including returning it to a non-triggered state when
    /// appropriate.
    pub fn new(fd: BorrowedFd<'a>) -> Self {
        Self(fd)
    }

    /// The underlying descriptor, borrowed for the caller's lifetime.
    #[cfg_attr(feature = "ffi", ffier(skip))]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.0
    }
}

// Re-exported so a crate that registers this type in its `library_definition!`
// can name the generated helper module. See ffier task
// `cross-crate-trait-error-type-resolution.md`.
#[cfg(feature = "ffi")]
#[doc(hidden)]
pub use _ffier_event_rx as __ffier_helper_event_rx;

impl AsFd for EventRx<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0
    }
}
