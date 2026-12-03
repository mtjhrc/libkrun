#![cfg(unix)]

use libkrun_via_cdylib::{
    self as krun, DisplayBackendError, DisplayBackendFactory, DisplayBackendImpl,
    DisplayBackendInstance, DisplayInfoWriter, Frame, GpuCapset, GpuDevice, Rect, ResourceFormat,
};
use libloading::os::unix::{Library, RTLD_GLOBAL, RTLD_NOW};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

static LIBRARY: OnceLock<Library> = OnceLock::new();

/// A backend that fills frames with a recognisable pattern and counts calls.
struct Backend {
    pixels: Vec<u8>,
    frame_allocated: bool,
    presented: usize,
    discarded: usize,
}

impl Backend {
    fn new(width: u32, height: u32) -> Self {
        Self {
            pixels: vec![0; width as usize * height as usize * 4],
            frame_allocated: false,
            presented: 0,
            discarded: 0,
        }
    }
}

impl DisplayBackendImpl for Backend {
    fn display_info(
        &mut self,
        index: u32,
        mut info: DisplayInfoWriter<'_>,
    ) -> Result<(), DisplayBackendError> {
        assert_eq!(index, 0);
        info.size(2, 2);
        Ok(())
    }

    fn configure_scanout(
        &mut self,
        scanout_id: u32,
        _display_width: u32,
        _display_height: u32,
        width: u32,
        height: u32,
        format: ResourceFormat,
    ) -> Result<(), DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        assert_eq!(format, ResourceFormat::BlueGreenRedPad);
        self.pixels = vec![0; width as usize * height as usize * 4];
        Ok(())
    }

    fn disable_scanout(&mut self, scanout_id: u32) -> Result<(), DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        Ok(())
    }

    fn alloc_frame(&mut self, scanout_id: u32) -> Result<Frame, DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        if self.frame_allocated {
            return Err(DisplayBackendError::OutOfBuffers);
        }
        self.frame_allocated = true;
        Ok(Frame { id: 7 })
    }

    fn frame_buffer(&mut self, frame: Frame) -> Result<&mut [u8], DisplayBackendError> {
        assert_eq!(frame.id, 7);
        assert!(self.frame_allocated);
        Ok(self.pixels.as_mut_slice())
    }

    fn present_frame(
        &mut self,
        scanout_id: u32,
        frame: Frame,
        damage_area: Option<&Rect>,
    ) -> Result<(), DisplayBackendError> {
        assert_eq!(scanout_id, 0);
        assert_eq!(frame.id, 7);
        assert!(damage_area.is_some_and(|r| r.width == 2 && r.height == 2));
        assert!(self.frame_allocated);
        self.frame_allocated = false;
        self.presented += 1;
        Ok(())
    }

    fn discard_frame(&mut self, frame: Frame) {
        assert_eq!(frame.id, 7);
        assert!(self.frame_allocated);
        self.frame_allocated = false;
        self.discarded += 1;
    }
}

/// The factory must survive being moved into the library and be dropped there.
struct Factory {
    width: u32,
    height: u32,
    created: AtomicUsize,
    dropped: AtomicUsize,
}

impl DisplayBackendFactory for Factory {
    fn display_count(&self) -> u32 {
        1
    }

    fn create(&mut self) -> Result<DisplayBackendInstance, DisplayBackendError> {
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok(DisplayBackendInstance::new(Backend::new(
            self.width,
            self.height,
        )))
    }
}

impl Drop for Factory {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
#[ignore = "requires libkrun built with FFI=1 GPU=1; set KRUN_DISPLAY_TEST_LIBRARY to override its path"]
fn generated_callbacks_cross_the_native_display_abi() {
    LIBRARY.get_or_init(|| {
        let path = std::env::var_os("KRUN_DISPLAY_TEST_LIBRARY")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/debug")
                    .join(if cfg!(target_os = "macos") {
                        "libkrun.dylib"
                    } else {
                        "libkrun.so"
                    })
            });
        unsafe { Library::open(Some(&path), RTLD_NOW | RTLD_GLOBAL) }
            .unwrap_or_else(|error| panic!("failed to load {}: {error}", path.display()))
    });
    krun::ffier::require(&[
        krun::ffier::Symbol::KrunErrorNew,
        krun::ffier::Symbol::KrunErrorDestroy,
        krun::ffier::Symbol::KrunDisplayBackendFactoryDestroy,
        krun::ffier::Symbol::KrunGpuDeviceNew,
        krun::ffier::Symbol::KrunGpuDeviceSetDisplayBackend,
        krun::ffier::Symbol::KrunGpuDeviceDestroy,
        krun::ffier::Symbol::KrunDisplayBackendInstanceConfigureScanout,
        krun::ffier::Symbol::KrunDisplayBackendInstanceAllocFrame,
        krun::ffier::Symbol::KrunDisplayBackendInstanceFrameBuffer,
        krun::ffier::Symbol::KrunDisplayBackendInstancePresentFrame,
        krun::ffier::Symbol::KrunDisplayBackendInstanceDiscardFrame,
        krun::ffier::Symbol::KrunDisplayBackendInstanceDestroy,
    ])
    .unwrap();

    // `set_display_backend` hands the factory to the library across the C ABI,
    // which is the path a real embedder takes.
    let mut gpu = GpuDevice::new(GpuCapset::empty()).unwrap();
    gpu.set_display_backend(Factory {
        width: 2,
        height: 2,
        created: AtomicUsize::new(0),
        dropped: AtomicUsize::new(0),
    });
    let mut instance = DisplayBackendInstance::new(Backend::new(2, 2));

    instance
        .configure_scanout(0, 2, 2, 2, 2, ResourceFormat::BlueGreenRedPad)
        .unwrap();

    let frame = instance.alloc_frame(0).unwrap();
    assert_eq!(frame.id, 7);
    instance.frame_buffer(frame).unwrap().fill(0x5a);
    instance
        .present_frame(
            0,
            frame,
            Some(&Rect {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
            }),
        )
        .unwrap();

    // The release path: a frame that is never presented must be discardable.
    let frame = instance.alloc_frame(0).unwrap();
    instance.discard_frame(frame);

    // A second allocation while one is outstanding is an error, not an abort.
    let stale = instance.alloc_frame(0).unwrap();
    assert!(matches!(
        instance.alloc_frame(0),
        Err(DisplayBackendError::OutOfBuffers)
    ));
    instance.discard_frame(stale);
}
