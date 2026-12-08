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
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::Context;
use krun::{DeviceManager, GpuCapset};
use vm_backend::{
    AgentDisplayFactory, Axis, DisplayInputOptions, DisplaySettings, InputDeviceSpec, PhysicalSize,
    TouchArea, TouchInjector, TouchScreenOptions, create_inputs,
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

#[derive(Parser, Debug)]
struct Args {
    #[arg(long)]
    root_dir: CString,

    executable: Option<CString>,
    argv: Vec<CString>,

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
}

fn krun_thread(
    args: &Args,
    factory: AgentDisplayFactory,
    input_specs: Vec<InputDeviceSpec>,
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

    let root_dir = args
        .root_dir
        .to_str()
        .context("root_dir must be valid UTF-8")?;
    // The overlay borrows this config, so it must outlive the FsDevice.
    let exec = args.executable.as_ref().unwrap().to_str().unwrap();
    let argv_strs: Vec<&str> = args.argv.iter().map(|a| a.to_str().unwrap()).collect();
    let mut full_argv: Vec<&str> = vec![exec];
    full_argv.extend_from_slice(&argv_strs);
    let init_config = krun_init::Config::builder().args(&full_argv).build();

    let mut rootfs = krun::FsDevice::new("/dev/root", root_dir)
        .map_err(|e| anyhow::anyhow!("FsDevice::new: {e}"))?;

    let mut payload =
        krun::Payload::load_krunfw().map_err(|e| anyhow::anyhow!("load_krunfw: {e}"))?;

    let mut overlay = krun::FsOverlay::new();
    init_config
        .apply(&mut overlay, &mut payload)
        .map_err(|e| anyhow::anyhow!("Config::apply: {e}"))?;
    rootfs.set_overlay(overlay);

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

    let input_files = args
        .input
        .iter()
        .map(|input| {
            File::open(input).with_context(|| format!("Failed to open input device {input:?}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    let mut devices = krun::MmioDeviceManager::new();
    devices.add(rootfs);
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

    for file in &input_files {
        let input_device = krun::InputDevice::new_from_fd(file.as_fd())
            .map_err(|e| anyhow::anyhow!("InputDevice::new_from_fd: {e}"))?;
        devices.add(input_device);
    }

    for spec in input_specs {
        devices.add(krun::InputDevice::new(spec.config, spec.port));
    }

    let vmm = krun::VmmBuilder::new()
        .vcpus(4)
        .map_err(|e| anyhow::anyhow!("vcpus: {e}"))?
        .ram_mib(4096)
        .map_err(|e| anyhow::anyhow!("ram_mib: {e}"))?
        .payload(payload)
        .devices(devices)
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

    let mut per_display_inputs = vec![vec![]; args.display.len()];
    for (idx, display) in args.display.iter().enumerate() {
        if display.touch {
            per_display_inputs[idx].push(DisplayInputOptions::TouchScreen(TouchScreenOptions {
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
            }));
        }
    }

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

    let factory = AgentDisplayFactory::new(displays).context("create the display backend")?;
    let publisher = factory.publisher();
    let resize = factory.resize();
    let touch_options: Vec<_> = per_display_inputs
        .iter()
        .flatten()
        .map(|DisplayInputOptions::TouchScreen(options)| options.clone())
        .collect();
    let (input_senders, input_specs) = create_inputs(args.keyboard_input, per_display_inputs)
        .context("create the input devices")?;

    let touch: Vec<Arc<Mutex<TouchInjector>>> = touch_options
        .iter()
        .map(|options| Arc::new(Mutex::new(TouchInjector::new(options.clone()))))
        .collect();

    let inputs = gtk_display::bind_inputs(
        &input_senders,
        args.keyboard_input,
        touch.iter().cloned().zip(touch_options.iter().cloned()),
    );
    let window = gtk_display::window(
        "libkrun examples/gui_vm".to_string(),
        &publisher,
        resize,
        inputs,
        false,
    )
    .context("create the window")?;

    thread::scope(|s| {
        s.spawn(|| {
            if let Err(e) = krun_thread(&args, factory, input_specs) {
                eprintln!("{e}");
                exit(1);
            }
        });
        window.run()
    });
    unreachable!("Expected libkrun (or error handling) to exit the process");
}
