use clap::Parser;
use clap_derive::Parser;

use log::LevelFilter;
use regex::{Captures, Regex};
use std::ffi::CString;
use std::fmt::Display;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::exit;
use std::str::FromStr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::Context;
use krun::{DeviceManager, DiskFormat, GpuCapset, KernelFormat};
use vm_agent::AgentControl;
use vm_backend::{
    AgentDisplayFactory, Axis, DisplayInputOptions, DisplaySettings, PhysicalSize, TouchArea,
    TouchInjector, TouchScreenOptions, create_inputs,
};

#[derive(Debug, Clone, Copy)]
struct DisplayArg {
    width: u32,
    height: u32,
    refresh_rate: Option<u32>,
    physical_size: Option<PhysicalSize>,
    touch: bool,
}

/// Parses a display settings string.
/// The expected format is "WIDTHxHEIGHT[@FPS][:DPIdpi|:PHYSICAL_WIDTHxPHYSICAL_HEIGHTmm]".
fn parse_display(display_string: &str) -> Result<DisplayArg, String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?P<width>\d+)x(?P<height>\d+)(?:@(?P<refresh_rate>\d+))?(?::(?P<dpi>\d+)dpi|:(?P<width_mm>\d+)x(?P<height_mm>\d+)mm)?(?P<touch>\+touch(screen)?)?$",
        ).unwrap()
    });

    let captures = RE.captures(display_string).ok_or_else(|| {
        format!("Invalid display string '{display_string}' format. Examples of valid values:\n '1920x1080', '1920x1080+touch','1920x1080@60', '1920x1080:162x91mm', '1920x1080:300dpi', '1920x1080@90:300dpi+touch'")
    })?;

    fn parse_group<T: FromStr>(captures: &Captures, name: &str) -> Result<Option<T>, String>
    where
        T::Err: Display,
    {
        captures
            .name(name)
            .map(|match_| {
                match_
                    .as_str()
                    .parse::<T>()
                    .map_err(|e| format!("Failed to parse {name}: {e}"))
            })
            .transpose()
    }

    Ok(DisplayArg {
        width: parse_group(&captures, "width")?.expect("regex bug"),
        height: parse_group(&captures, "height")?.expect("regex bug"),
        refresh_rate: parse_group(&captures, "refresh_rate")?,
        physical_size: match (
            parse_group(&captures, "dpi")?,
            parse_group(&captures, "width_mm")?,
            parse_group(&captures, "height_mm")?,
        ) {
            (Some(dpi), None, None) => Some(PhysicalSize::Dpi(dpi)),
            (None, Some(width_mm), Some(height_mm)) => {
                Some(PhysicalSize::DimensionsMillimeters(width_mm, height_mm))
            }
            (None, None, None) => None,
            _ => unreachable!("regex bug"),
        },
        touch: captures.name("touch").is_some(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VirtiofsArg {
    tag: String,
    host_dir: String,
}

fn parse_virtiofs(value: &str) -> Result<VirtiofsArg, String> {
    let (tag, host_dir) = value.split_once('=').ok_or("Expected TAG=HOST_DIR")?;
    Ok(VirtiofsArg {
        tag: tag.to_string(),
        host_dir: host_dir.to_string(),
    })
}

fn parse_disk_format(value: &str) -> Result<DiskFormat, String> {
    match value {
        "raw" => Ok(DiskFormat::Raw),
        "qcow2" => Ok(DiskFormat::Qcow2),
        "vmdk" => Ok(DiskFormat::Vmdk),
        _ => Err("Expected raw, qcow2, or vmdk".to_string()),
    }
}

fn parse_kernel_format(value: &str) -> Result<KernelFormat, String> {
    match value {
        "elf" => Ok(KernelFormat::Elf),
        "raw" => Ok(KernelFormat::Raw),
        "pe-gz" => Ok(KernelFormat::PeGz),
        "image-bz2" => Ok(KernelFormat::ImageBz2),
        "image-gz" => Ok(KernelFormat::ImageGz),
        "image-zstd" => Ok(KernelFormat::ImageZstd),
        _ => Err("Expected elf, raw, pe-gz, image-bz2, image-gz, or image-zstd".to_string()),
    }
}

#[derive(Parser, Debug)]
struct Args {
    #[arg(
        long,
        required_unless_present_any = ["print_socket_protocol", "root_disk"],
        conflicts_with = "root_disk"
    )]
    root_dir: Option<CString>,

    #[arg(requires = "root_dir")]
    executable: Option<CString>,
    #[arg(requires = "executable")]
    argv: Vec<CString>,

    /// Disk image containing the guest root filesystem
    #[arg(long, conflicts_with_all = ["executable", "argv"])]
    root_disk: Option<CString>,

    /// Disk image format: raw, qcow2, or vmdk (default: raw)
    #[arg(long, requires = "root_disk", value_parser = parse_disk_format)]
    disk_format: Option<DiskFormat>,

    /// External kernel image
    #[arg(
        long,
        required_unless_present_any = ["root_dir", "libkrunfw_kernel", "print_socket_protocol"],
        conflicts_with = "libkrunfw_kernel"
    )]
    kernel: Option<CString>,

    /// Use the embedded libkrunfw kernel with the root disk, without an initramfs
    #[arg(
        long,
        requires = "root_disk",
        conflicts_with_all = ["kernel", "initrd", "kernel_format"]
    )]
    libkrunfw_kernel: bool,

    /// Kernel format: elf, raw, pe-gz, image-bz2, image-gz, or image-zstd
    #[arg(long, requires = "kernel", value_parser = parse_kernel_format)]
    kernel_format: Option<KernelFormat>,

    /// Initramfs for the external kernel
    #[arg(long, requires = "kernel")]
    initrd: Option<CString>,

    /// Kernel command line, including the root device (default: console=hvc0)
    #[arg(long)]
    kernel_cmdline: Option<String>,

    /// Describe virtio-mmio devices in ACPI instead of the kernel command line
    #[arg(long)]
    acpi: bool,

    /// Connect virtio-net to a passt Unix stream socket
    #[arg(long)]
    passt_socket: Option<CString>,

    /// Share a writable host directory over virtiofs; repeat for multiple shares
    ///
    /// Mount in the guest with: mount -t virtiofs TAG /mount/point
    #[arg(long, value_name = "TAG=HOST_DIR", value_parser = parse_virtiofs)]
    virtiofs: Vec<VirtiofsArg>,

    // Display specifications in the format WIDTHxHEIGHT[@FPS][:DPIdpi|:PHYSICAL_WIDTHxPHYSICAL_HEIGHTmm]
    #[clap(long, value_parser = parse_display)]
    display: Vec<DisplayArg>,

    /// Attach a virtual keyboard input device
    #[arg(long)]
    keyboard_input: bool,

    /// Pipe (or file) where to write log (with terminal color formatting)
    #[arg(long)]
    color_log: Option<PathBuf>,

    /// Passthrough an input device (e.g. /dev/input/event0)
    #[arg(long)]
    input: Vec<PathBuf>,

    /// Use vhost-user GPU backend at the given socket path (disables built-in GPU)
    #[arg(long)]
    vhost_user_gpu: Option<PathBuf>,

    /// Serve an agent control socket at this path
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Do not open a window
    ///
    /// Frames are still produced and served over the socket; only the screen is
    /// left out. Use this in CI.
    #[arg(long)]
    headless: bool,

    /// Show the guest without accepting input from the window
    ///
    /// Lets a person watch an automated run without their clicks changing it.
    #[arg(long)]
    gui_readonly: bool,

    /// Print the agent control socket protocol and exit
    #[arg(long)]
    print_socket_protocol: bool,
}

fn krun_thread(
    args: &Args,
    factory: AgentDisplayFactory,
    input_specs: Vec<vm_backend::InputDeviceSpec>,
) -> anyhow::Result<()> {
    let (target, level, style) = if let Some(path) = &args.color_log {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .context("Failed to open log output")?;
        let leaked_file: &'static File = Box::leak(Box::new(file));
        (
            Some(leaked_file.as_fd()),
            krun::LogLevel::Trace,
            krun::LogStyle::Always,
        )
    } else {
        (None, krun::LogLevel::Warn, krun::LogStyle::Auto)
    };

    krun::init_log(target, level, style, krun::LogOptions::empty())
        .map_err(|e| anyhow::anyhow!("init_log: {e}"))?;

    // The overlay borrows this config, so it must outlive the devices it is added to.
    let init_config = match &args.executable {
        Some(exec) => {
            let mut full_argv = vec![exec.to_str()?];
            full_argv.extend(
                args.argv
                    .iter()
                    .map(|arg| arg.to_str())
                    .collect::<Result<Vec<_>, _>>()?,
            );
            Some(krun_init::Config::builder().args(&full_argv).build())
        }
        None => None,
    };

    let mut payload = if let Some(kernel) = &args.kernel {
        let default_format = if cfg!(target_arch = "x86_64") {
            KernelFormat::Elf
        } else {
            KernelFormat::Raw
        };
        let default_cmdline = if args.root_dir.is_some() {
            "rootfstype=virtiofs rw console=hvc0"
        } else {
            "console=hvc0"
        };
        krun::Payload::load_external(
            kernel.to_str()?,
            args.kernel_format.unwrap_or(default_format),
            args.initrd.as_ref().map(|path| path.to_str()).transpose()?,
            args.kernel_cmdline.as_deref().unwrap_or(default_cmdline),
        )
        .map_err(|e| anyhow::anyhow!("Payload::load_external: {e}"))?
    } else {
        let mut payload =
            krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e}"))?;
        if let Some(cmdline) = &args.kernel_cmdline {
            payload.append_cmdline(cmdline);
        }
        payload
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut console_builder = krun::ConsoleDevice::builder();
    console_builder
        .add_default_console(
            Some(stdin.as_fd()),
            Some(stdout.as_fd()),
            Some(stderr.as_fd()),
        )
        .map_err(|e| anyhow::anyhow!("add_default_console: {e}"))?;
    let console = console_builder
        .build()
        .map_err(|e| anyhow::anyhow!("ConsoleDevice::build: {e}"))?;

    let mut devices = krun::MmioDeviceManager::new();
    if let Some(root_dir) = &args.root_dir {
        let root_dir = root_dir.to_str().context("root_dir must be valid UTF-8")?;
        let mut rootfs = krun::FsDevice::new("/dev/root", root_dir)
            .map_err(|e| anyhow::anyhow!("FsDevice::new: {e}"))?;
        if let Some(init_config) = &init_config {
            let mut overlay = krun::FsOverlay::new();
            init_config
                .apply(&mut overlay, &mut payload)
                .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?;
            rootfs.set_overlay(overlay);
        }
        devices.add(rootfs);
    } else {
        let disk = args
            .root_disk
            .as_ref()
            .context("--root-disk is required without --root-dir")?;
        let disk = krun::BlockDevice::new(
            "root",
            disk.to_str()?,
            args.disk_format.unwrap_or(DiskFormat::Raw),
        )
        .map_err(|e| anyhow::anyhow!("BlockDevice::new: {e}"))?;
        devices.add(disk);
    }

    for share in &args.virtiofs {
        let filesystem = krun::FsDevice::new(&share.tag, &share.host_dir).map_err(|e| {
            anyhow::anyhow!("Failed to share {} as {}: {e}", share.host_dir, share.tag)
        })?;
        devices.add(filesystem);
    }

    if let Some(socket) = &args.passt_socket {
        let mac = [0x52, 0x54, 0x00, 0x44, 0x00, 0x01];
        let features = (1 << 0) | (1 << 1) | (1 << 7) | (1 << 10) | (1 << 11) | (1 << 14);
        let network = krun::NetDevice::new_unixstream_path(
            "net0",
            socket.to_str()?,
            &mac,
            features,
            krun::NetFlags::empty(),
        )
        .map_err(|e| anyhow::anyhow!("NetDevice::new_unixstream_path: {e}"))?;
        devices.add(network);
    }

    devices.add(console);

    #[cfg(target_os = "linux")]
    if let Some(socket_path) = &args.vhost_user_gpu {
        const VIRTIO_ID_GPU: u32 = 16;
        let queue_sizes = [1024u16; 2];
        let mut vhost_gpu = krun::VhostUserDevice::new(
            VIRTIO_ID_GPU,
            socket_path
                .to_str()
                .context("socket path must be valid UTF-8")?,
            "vhost-user-gpu",
            2,
            &queue_sizes,
        )
        .map_err(|e| anyhow::anyhow!("VhostUserDevice::new: {e}"))?;
        vhost_gpu.set_display_backend(factory);
        devices.add(vhost_gpu);
    } else {
        let mut gpu = krun::GpuDevice::new(GpuCapset::VIRGL | GpuCapset::VENUS)
            .map_err(|e| anyhow::anyhow!("GpuDevice::new: {e}"))?
            .use_egl(true);
        gpu.set_display_backend(factory);
        devices.add(gpu);
    }
    #[cfg(not(target_os = "linux"))]
    {
        if args.vhost_user_gpu.is_some() {
            anyhow::bail!("vhost-user-gpu is only supported on Linux");
        }
        let mut gpu = krun::GpuDevice::new(GpuCapset::VIRGL | GpuCapset::VENUS)
            .map_err(|e| anyhow::anyhow!("GpuDevice::new: {e}"))?
            .use_egl(true);
        gpu.set_display_backend(factory);
        devices.add(gpu);
    }

    let input_files = args
        .input
        .iter()
        .map(|input| {
            File::open(input).with_context(|| format!("Failed to open input device {input:?}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    for file in &input_files {
        let input_device = krun::InputDevice::new_from_fd(file.as_fd())
            .map_err(|e| anyhow::anyhow!("InputDevice::new_from_fd: {e}"))?;
        devices.add(input_device);
    }

    for spec in input_specs {
        devices.add(krun::InputDevice::new(spec.config, spec.port));
    }

    let mut builder = krun::VmmBuilder::new()
        .vcpus(4)
        .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
        .ram_mib(4096)
        .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
        .payload(payload)
        .devices(devices);
    if args.acpi {
        builder = builder
            .acpi(true)
            .map_err(|e| anyhow::anyhow!("acpi: {e}"))?;
    }
    let vmm = builder
        .build()
        .map_err(|e| anyhow::anyhow!("VmmBuilder::build: {e}"))?;

    let error = vmm.run().unwrap_err();
    Err(anyhow::anyhow!("Vmm::run: {error}"))
}

fn main() -> anyhow::Result<()> {
    env_logger::builder()
        .filter_level(LevelFilter::Debug)
        .init();
    let args = Args::parse();

    if args.print_socket_protocol {
        print!("{}", vm_agent::socket_protocol());
        return Ok(());
    }

    let per_display_inputs: Vec<Vec<DisplayInputOptions>> = args
        .display
        .iter()
        .map(|display| {
            if display.touch {
                vec![DisplayInputOptions::TouchScreen(TouchScreenOptions {
                    // There is no specific reason for these axis sizes, just picked what my
                    // physical hardware had
                    area: TouchArea {
                        x: Axis {
                            max: 13764,
                            res: 40,
                            fuzz: 40,
                            ..Default::default()
                        },
                        y: Axis {
                            max: 7740,
                            res: 40,
                            fuzz: 40,
                            ..Default::default()
                        },
                    },
                    emit_mt: true,
                    emit_non_mt: false,
                    triggered_by_mouse: true,
                    device_name: None,
                })]
            } else {
                Vec::new()
            }
        })
        .collect();

    let displays: Vec<DisplaySettings> = args
        .display
        .iter()
        .map(|display| DisplaySettings {
            width: display.width,
            height: display.height,
            refresh_rate: display.refresh_rate,
            physical_size: display.physical_size,
        })
        .collect();
    if displays.is_empty() {
        anyhow::bail!("at least one --display is required");
    }

    let factory = AgentDisplayFactory::new(displays).context("create the display backend")?;
    let publisher = factory.publisher();
    let shared = factory.shared();
    let resize = factory.resize();
    let (input_senders, input_specs) = create_inputs(args.keyboard_input, per_display_inputs)
        .context("create the input devices")?;

    let touch_options: Vec<TouchScreenOptions> = args
        .display
        .iter()
        .filter(|display| display.touch)
        .map(|_| TouchScreenOptions {
            area: TouchArea {
                x: Axis {
                    max: 13764,
                    res: 40,
                    fuzz: 40,
                    ..Default::default()
                },
                y: Axis {
                    max: 7740,
                    res: 40,
                    fuzz: 40,
                    ..Default::default()
                },
            },
            emit_mt: true,
            emit_non_mt: false,
            triggered_by_mouse: true,
            device_name: None,
        })
        .collect();
    let touch: Vec<Arc<Mutex<TouchInjector>>> = touch_options
        .iter()
        .map(|options| Arc::new(Mutex::new(TouchInjector::new(options.clone()))))
        .collect();

    let shutdown = Arc::new(AtomicBool::new(false));
    let _socket = match &args.socket {
        Some(path) => {
            let control = AgentControl::new(
                shared.clone(),
                input_senders.clone(),
                touch.clone(),
                args.keyboard_input,
                !args.headless,
            );
            Some(vm_agent::serve(
                path.clone(),
                Arc::new(control),
                shutdown.clone(),
            )?)
        }
        None => None,
    };

    let window = if args.headless {
        None
    } else {
        let inputs = gtk_display::bind_inputs(
            &input_senders,
            args.keyboard_input,
            touch.iter().cloned().zip(touch_options.iter().cloned()),
        );
        Some(
            gtk_display::window(
                "libkrun examples/gui_vm".to_string(),
                &publisher,
                resize,
                inputs,
                args.gui_readonly,
            )
            .context("create the window")?,
        )
    };

    thread::scope(|s| {
        s.spawn(|| {
            if let Err(e) = krun_thread(&args, factory, input_specs) {
                eprintln!("{e}");
                shutdown.store(true, Ordering::SeqCst);
                exit(1);
            }
        });
        match window {
            Some(window) => window.run(),
            None => loop {
                thread::park();
            },
        }
    });
    unreachable!("Expected libkrun (or error handling) to exit the process");
}
