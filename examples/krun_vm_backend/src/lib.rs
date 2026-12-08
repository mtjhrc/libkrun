//! Display and input backends for a libkrun microVM.
//!
//! The backends here are the authoritative ones: they own the guest
//! framebuffer and the input event channels, and they do not depend on any GUI
//! toolkit. A window is an optional observer that receives a copy of every
//! frame; it never supplies pixels or decides what the guest sees.
//!
//! Layers built on this crate:
//!
//! * `gtk_display` consumes [`FrameEvent`]s and renders them in a window.
//! * `gui_vm` with `--socket` serves the framebuffer and the input devices to
//!   an agent.
//!
//! Because screenshots and the window both read the same buffer, a headless run
//! and a run with a window present the same pixels for the same input.

mod axis;
mod display;
mod events;
mod input;
mod keys;
mod touch;

/// Matches `VIRTIO_GPU_MAX_SCANOUTS`, the most scanouts a guest can ask for.
pub const MAX_SCANOUTS: usize = 16;

pub use axis::{Axis, DisplayInputOptions, MAX_FINGERS, TouchArea, TouchScreenOptions};
pub use display::{AgentDisplay, AgentDisplayFactory, DisplaySettings, PhysicalSize};
pub use events::{
    Damage, DisplayResize, Frame, FrameEvent, FrameSource, IdleResult, Publisher, ScanoutGeometry,
    SharedState,
};
pub use input::{
    InputConfig, InputDeviceSpec, InputPort, InputSenders, create_inputs, map_position,
};
pub use keys::{
    InputEvent, SUPPORTED_KEYBOARD_KEYS, SYN_REPORT, key_events, supports_key, text_events,
};
pub use touch::{TouchInjector, TouchState};
