//! The display backend resizes its display twice, firing its change event
//! each time; the guest sees each new mode on the built-in virtio GPU.

use macros::{guest, host};

pub struct TestGpuDisplayResize;

#[cfg(any(feature = "guest", feature = "gpu", feature = "dynamic-linking"))]
mod protocol {
    pub const CONTROL_PORT: &str = "gpu-test-control";
    /// The display's sizes in order. The host moves to the next size once the
    /// guest reports `MODE {width}x{height}` for the current one.
    pub const SIZES: [(u32, u32); 3] = [(640, 480), (800, 600), (1024, 768)];
    /// The host's answer once the guest has seen every size; anything else
    /// starts with `FAIL`.
    pub const PASS: &str = "PASS\n";
}

#[host]
#[cfg(not(any(feature = "gpu", feature = "dynamic-linking")))]
mod disabled {
    use super::TestGpuDisplayResize;
    use crate::{ShouldRun, Test, TestSetup};

    impl Test for TestGpuDisplayResize {
        fn should_run(&self) -> ShouldRun {
            ShouldRun::No("gpu feature not enabled in this test build")
        }

        fn start_vm(self: Box<Self>, _test_setup: TestSetup) -> anyhow::Result<()> {
            unreachable!()
        }
    }
}

#[host]
#[cfg(any(feature = "gpu", feature = "dynamic-linking"))]
mod host {
    use super::TestGpuDisplayResize;
    use super::protocol::*;
    use crate::common::{build_init_config, setup_standard_devices};
    use crate::{ShouldRun, Test, TestSetup};
    #[cfg(feature = "dynamic-linking")]
    use krun::{DeviceManager, ffier::Symbol};
    use krun::{
        DisplayBackend, DisplayBackendError, DisplayBackendFactory, DisplayInfoWriter, EventRx,
        GpuCapset, GpuDevice, Rect, ResourceFormat,
    };
    use nix::errno::Errno;
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    /// What the test shares with the factory and its backend.
    struct Shared {
        /// The display size the backend reports.
        size: Mutex<(u32, u32)>,
        /// How often the device asked the backend about its display.
        queries: AtomicUsize,
    }

    struct Factory {
        shared: Arc<Shared>,
        changed: Arc<OwnedFd>,
    }

    impl DisplayBackendFactory for Factory {
        type Instance = Backend;

        fn display_count(&self) -> u32 {
            1
        }

        fn create(&mut self) -> Result<Backend, DisplayBackendError> {
            Ok(Backend {
                shared: self.shared.clone(),
                changed: self.changed.clone(),
                pixels: Vec::new(),
            })
        }
    }

    /// Accepts every frame and reports the current size.
    struct Backend {
        shared: Arc<Shared>,
        changed: Arc<OwnedFd>,
        pixels: Vec<u8>,
    }

    impl DisplayBackend for Backend {
        fn display_info(
            &mut self,
            index: u32,
            mut info: DisplayInfoWriter<'_>,
        ) -> Result<(), DisplayBackendError> {
            assert_eq!(index, 0);
            self.shared.queries.fetch_add(1, Ordering::SeqCst);
            let (width, height) = *self.shared.size.lock().unwrap();
            info.size(width, height);
            Ok(())
        }

        fn configure_scanout(
            &mut self,
            _scanout_id: u32,
            _display_width: u32,
            _display_height: u32,
            width: u32,
            height: u32,
            _format: ResourceFormat,
        ) -> Result<(), DisplayBackendError> {
            self.pixels = vec![0; width as usize * height as usize * 4];
            Ok(())
        }

        fn disable_scanout(&mut self, _scanout_id: u32) -> Result<(), DisplayBackendError> {
            Ok(())
        }

        fn alloc_frame(&mut self, _scanout_id: u32) -> Result<u32, DisplayBackendError> {
            Ok(1)
        }

        fn frame_buffer(&mut self, _frame_id: u32) -> Result<&mut [u8], DisplayBackendError> {
            Ok(self.pixels.as_mut_slice())
        }

        fn present_frame(
            &mut self,
            _scanout_id: u32,
            _frame_id: u32,
            _damage_area: Option<&Rect>,
        ) -> Result<(), DisplayBackendError> {
            Ok(())
        }

        fn display_change_event(&self) -> Result<EventRx<'_>, DisplayBackendError> {
            Ok(EventRx::from_fd(self.changed.as_fd(), 1, 0))
        }
    }

    /// Each time the guest sees the current size, move to the next one. Then
    /// check that the device drained the event and refreshed the display.
    fn resize(
        control: &UnixStream,
        shared: &Shared,
        changed: &OwnedFd,
        notify: &OwnedFd,
    ) -> Result<(), String> {
        let mut control = BufReader::new(control);
        for (index, (width, height)) in SIZES.into_iter().enumerate() {
            let mut seen = String::new();
            control
                .read_line(&mut seen)
                .map_err(|error| format!("cannot read the guest's mode: {error}"))?;
            if seen != format!("MODE {width}x{height}\n") {
                return Err(format!(
                    "guest reported {seen:?}, expected {width}x{height}"
                ));
            }
            if index > 0 && nix::unistd::read(changed.as_raw_fd(), &mut [0]) != Err(Errno::EAGAIN) {
                return Err("the display change descriptor was not drained".into());
            }
            if let Some(&next) = SIZES.get(index + 1) {
                *shared.size.lock().unwrap() = next;
                nix::unistd::write(notify, &[1, 1])
                    .map_err(|error| format!("cannot fire the change event: {error}"))?;
            }
        }
        let queries = shared.queries.load(Ordering::SeqCst);
        if queries != SIZES.len() {
            return Err(format!(
                "the device asked about the display {queries} times, expected {}",
                SIZES.len()
            ));
        }
        Ok(())
    }

    impl Test for TestGpuDisplayResize {
        fn should_run(&self) -> ShouldRun {
            if cfg!(target_arch = "riscv64") {
                return ShouldRun::No("riscv64 firmware does not enable virtio-gpu");
            }
            #[cfg(feature = "dynamic-linking")]
            if !Symbol::KrunGpuDeviceNew.is_available() {
                return ShouldRun::No("gpu feature not enabled in this libkrun build");
            }
            ShouldRun::Yes
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let stderr = io::stderr();
            let init_config = build_init_config(&test_setup.test_case, &[]);
            let (guest_control, host_control) = UnixStream::pair()?;
            host_control.set_read_timeout(Some(Duration::from_secs(25)))?;
            let (changed, notify) = nix::unistd::pipe()?;
            fcntl(changed.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
            let changed = Arc::new(changed);
            let shared = Arc::new(Shared {
                size: Mutex::new(SIZES[0]),
                queries: AtomicUsize::new(0),
            });
            let (mut devices, payload) =
                setup_standard_devices(&test_setup, &init_config, &stdin, &stdout, &stderr)?;

            let mut console = krun::ConsoleDevice::builder();
            console
                .add_inout_port(
                    CONTROL_PORT,
                    Some(guest_control.as_fd()),
                    Some(guest_control.as_fd()),
                    None,
                )
                .map_err(|error| anyhow::anyhow!("gpu control console: {error}"))?;
            devices.add(
                console
                    .build()
                    .map_err(|error| anyhow::anyhow!("gpu control console: {error}"))?,
            );
            let mut gpu = GpuDevice::new(GpuCapset::empty())
                .map_err(|error| anyhow::anyhow!("gpu: {error}"))?
                .shm_size(64 << 20);
            gpu.set_display_backend(Factory {
                shared: shared.clone(),
                changed: changed.clone(),
            });
            devices.add(gpu);

            let vmm = krun::VmmBuilder::new()
                .vcpus(1)
                .map_err(|error| anyhow::anyhow!("vcpus: {error}"))?
                .ram_mib(256)
                .map_err(|error| anyhow::anyhow!("ram_mib: {error}"))?
                .payload(payload)
                .devices(devices)
                .build()
                .map_err(|error| anyhow::anyhow!("build: {error}"))?;

            thread::spawn(move || {
                let verdict = match resize(&host_control, &shared, &changed, &notify) {
                    Ok(()) => PASS.to_owned(),
                    Err(error) => format!("FAIL {error}\n"),
                };
                let _ = (&host_control).write_all(verdict.as_bytes());
            });
            let error = vmm.run().unwrap_err();
            Err(anyhow::anyhow!("Vmm::run: {error}"))
        }

        fn timeout_secs(&self) -> u64 {
            30
        }
    }
}

#[guest]
#[cfg(target_os = "linux")]
mod guest {
    use super::TestGpuDisplayResize;
    use super::protocol::*;
    use crate::Test;
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::{Duration, Instant};

    fn wait_for<T>(what: &str, mut found: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(value) = found() {
                return value;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// The virtio GPU's connector in sysfs, such as `card0-Virtual-1`.
    fn connector() -> PathBuf {
        wait_for("the virtio-gpu connector", || {
            fs::read_dir("/sys/class/drm").ok()?.find_map(|entry| {
                let path = entry.ok()?.path();
                let name = path.file_name()?.to_str()?;
                (name.starts_with("card") && name.contains("-Virtual-")).then_some(path)
            })
        })
    }

    /// Probe the connector again and return its preferred mode.
    fn preferred_mode(connector: &Path) -> Option<String> {
        fs::write(connector.join("status"), "detect").ok()?;
        let modes = fs::read_to_string(connector.join("modes")).ok()?;
        modes.lines().next().map(str::to_owned)
    }

    fn wait_for_mode(connector: &Path, (width, height): (u32, u32)) {
        let mode = format!("{width}x{height}");
        wait_for(&format!("mode {mode}"), || {
            (preferred_mode(connector)? == mode).then_some(())
        });
    }

    impl Test for TestGpuDisplayResize {
        fn in_guest(self: Box<Self>) {
            let connector = connector();
            let control = wait_for("the control port", || {
                fs::read_dir("/sys/class/virtio-ports")
                    .ok()?
                    .find_map(|entry| {
                        let path = entry.ok()?.path();
                        let name = fs::read_to_string(path.join("name")).ok()?;
                        (name.trim() == CONTROL_PORT).then_some(path)
                    })
            });
            let mut control = OpenOptions::new()
                .read(true)
                .write(true)
                .open(Path::new("/dev").join(control.file_name().unwrap()))
                .expect("open gpu control port");
            for (width, height) in SIZES {
                wait_for_mode(&connector, (width, height));
                control
                    .write_all(format!("MODE {width}x{height}\n").as_bytes())
                    .unwrap();
            }
            let mut verdict = String::new();
            BufReader::new(&control)
                .read_line(&mut verdict)
                .expect("read the host's verdict");
            assert_eq!(verdict, PASS, "host verdict");
            println!("OK");
        }
    }
}
