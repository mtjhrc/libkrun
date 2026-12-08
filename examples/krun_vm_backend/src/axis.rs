//! Touchscreen geometry shared by the input device and the UI frontends.

use krun::InputAbsInfo;

#[derive(Copy, Clone, Debug, Default)]
pub struct Axis {
    pub min: i32,
    pub max: i32,
    pub res: i32,
    pub flat: i32,
    pub fuzz: i32,
}

impl From<Axis> for InputAbsInfo {
    fn from(val: Axis) -> Self {
        InputAbsInfo {
            min: val.min,
            max: val.max,
            fuzz: val.fuzz,
            flat: val.flat,
            res: val.res,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct TouchArea {
    pub x: Axis,
    pub y: Axis,
}

#[derive(Clone, Debug)]
pub struct TouchScreenOptions {
    /// Touchscreen area into which to map the events
    pub area: TouchArea,
    /// Enable emitting multitouch events
    pub emit_mt: bool,
    /// Enable emitting non-multitouch ABS_X/ABS_Y events (in addition to the multitouch events)
    pub emit_non_mt: bool,
    /// Whether a mouse press and drag on the window drives this touchscreen
    pub triggered_by_mouse: bool,
    /// Device name reported to the guest (defaults to "libkrun Touchscreen")
    pub device_name: Option<String>,
}

#[derive(Clone, Debug)]
pub enum DisplayInputOptions {
    TouchScreen(TouchScreenOptions),
}

pub const MAX_FINGERS: usize = 16;
