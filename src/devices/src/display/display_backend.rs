// Copyright 2026, Red Hat Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use krun_display::{
    DisplayBackendError, DisplayBackendFactory, DisplayBackendImpl, DisplayBackendInstance, Frame,
    Rect, ResourceFormat,
};

/// A backend that rejects every scanout operation.
///
/// Used for headless GPU acceleration, where the guest may render off-screen but
/// has no display attached.
pub struct NoopDisplayBackend;

impl DisplayBackendFactory for NoopDisplayBackend {
    fn create(&mut self) -> Result<DisplayBackendInstance, DisplayBackendError> {
        Ok(DisplayBackendInstance::new(NoopDisplay))
    }
}

struct NoopDisplay;

impl DisplayBackendImpl for NoopDisplay {
    fn configure_scanout(
        &mut self,
        _scanout_id: u32,
        _display_width: u32,
        _display_height: u32,
        _width: u32,
        _height: u32,
        _format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn disable_scanout(&mut self, _scanout_id: u32) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn alloc_frame(&mut self, _scanout_id: u32) -> Result<Frame, DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn frame_buffer(&mut self, _frame: Frame) -> Result<&mut [u8], DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }

    fn present_frame(
        &mut self,
        _scanout_id: u32,
        _frame: Frame,
        _damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        Err(DisplayBackendError::InvalidScanoutId)
    }
}
