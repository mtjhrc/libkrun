//! A GTK4 window for a libkrun microVM.
//!
//! The window is an observer: it renders [`FrameEvent`]s published by
//! [`vm_backend`] and writes input into the same channels an agent writes to. It
//! never owns the framebuffer, so a run with no window behaves identically.

mod display_worker;
#[cfg(target_os = "linux")]
mod dmabuf;
mod scanout_paintable;

pub use display_worker::DisplayWorker;
pub use gtk::gdk::MemoryFormat;

use gtk::gdk::MemoryFormat as GdkMemoryFormat;
use krun::{InputEvent, ResourceFormat};
use std::sync::{Arc, Mutex};
use utils::pollable_channel::{PollableChannelSender, pollable_channel};
use vm_backend::{
    DisplayResize, FrameEvent, InputSenders, Publisher, TouchInjector, TouchScreenOptions,
};

/// A touchscreen device the window drives.
///
/// The injector is shared with the agent socket, so both drivers produce the
/// same events.
#[derive(Clone)]
pub struct TouchBinding {
    pub scanout: u32,
    pub sender: PollableChannelSender<InputEvent>,
    pub injector: Arc<Mutex<TouchInjector>>,
    pub options: TouchScreenOptions,
}

/// The window's view of the VM's input devices.
#[derive(Default)]
pub struct InputBinding {
    pub keyboard: Option<PollableChannelSender<InputEvent>>,
    /// Touchscreens grouped by the display they belong to.
    pub touch: Vec<Vec<TouchBinding>>,
}

/// Owns the GTK main loop and everything the window needs.
pub struct GtkWindow {
    app_name: String,
    rx: utils::pollable_channel::PollableChannelReciever<FrameEvent>,
    resize: Arc<DisplayResize>,
    inputs: InputBinding,
    read_only: bool,
}

/// Registers a window as an observer of `publisher` and returns it.
///
/// [`GtkWindow::run`] must run on the thread that will own GTK, which is the
/// main thread everywhere but a few test harnesses.
pub fn window(
    app_name: String,
    publisher: &Publisher,
    resize: Arc<DisplayResize>,
    inputs: InputBinding,
    read_only: bool,
) -> anyhow::Result<GtkWindow> {
    let (tx, rx) = pollable_channel().map_err(|e| anyhow::anyhow!("window channel: {e}"))?;
    publisher.add_observer(tx);
    Ok(GtkWindow {
        app_name,
        rx,
        resize,
        inputs,
        read_only,
    })
}

impl GtkWindow {
    pub fn run(self) {
        // One controller set per display, which is what the worker indexes by
        // scanout id. Each display gets the touchscreens bound to it.
        DisplayWorker::run(
            self.app_name,
            self.rx,
            self.resize,
            self.inputs.keyboard,
            self.inputs.touch,
            self.read_only,
        );
    }
}

/// Binds the existing input senders to the window's controllers.
///
/// Mirrors the order [`vm_backend::create_inputs`] creates devices in: the
/// keyboard first when present, then one touchscreen per display.
pub fn bind_inputs(
    inputs: &InputSenders,
    keyboard: bool,
    touch: impl IntoIterator<Item = (Arc<Mutex<TouchInjector>>, TouchScreenOptions)>,
) -> InputBinding {
    let mut index = 0;
    let keyboard_sender = if keyboard {
        index += 1;
        inputs.get(0).cloned()
    } else {
        None
    };
    InputBinding {
        keyboard: keyboard_sender,
        touch: touch
            .into_iter()
            .enumerate()
            .filter_map(|(scanout, (injector, options))| {
                let sender = inputs.get(index)?.clone();
                index += 1;
                Some(TouchBinding {
                    scanout: scanout as u32,
                    sender,
                    injector,
                    options,
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .fold(
                Vec::<Vec<TouchBinding>>::new(),
                |mut per_scanout: Vec<Vec<TouchBinding>>, binding| {
                    let scanout = binding.scanout as usize;
                    if per_scanout.len() <= scanout {
                        per_scanout.resize_with(scanout + 1, Vec::new);
                    }
                    per_scanout[scanout].push(binding);
                    per_scanout
                },
            ),
    }
}

/// Translates a virtio-gpu scanout format to the GDK format used to render it.
///
/// Alpha is ignored: the guest treats it as opaque, and blending it with the
/// window background would make white-on-white content invisible.
fn memory_format(format: ResourceFormat) -> GdkMemoryFormat {
    match format {
        ResourceFormat::BlueGreenRedAlpha | ResourceFormat::BlueGreenRedPad => {
            GdkMemoryFormat::B8g8r8x8
        }
        ResourceFormat::AlphaRedGreenBlue | ResourceFormat::PadRedGreenBlue => {
            GdkMemoryFormat::X8r8g8b8
        }
        ResourceFormat::RedGreenBlueAlpha | ResourceFormat::RedGreenBluePad => {
            GdkMemoryFormat::R8g8b8x8
        }
        ResourceFormat::PadBlueGreenRed | ResourceFormat::AlphaBlueGreenRed => {
            GdkMemoryFormat::X8b8g8r8
        }
    }
}
