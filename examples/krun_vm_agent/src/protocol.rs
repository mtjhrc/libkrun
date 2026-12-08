//! The control protocol.
//!
//! One JSON object per line in each direction. Every response names the request
//! it answers with `id`, so a client can pipeline commands and match replies.
//! Failures carry `"ok": false` and an `error` string rather than closing the
//! connection, so a client can recover from a rejected command.

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Protocol and VM description; the first thing a client should ask.
    Hello,
    /// The latest frame's geometry and hash, without pixels.
    State {
        #[serde(default)]
        scanout: u32,
    },
    /// Waits for the display to settle and returns the frame's hash.
    ///
    /// `quiet_ms` is how long no new frame may arrive, `max_ms` caps the wait,
    /// and `require_new` demands a frame newer than the last command's.
    WaitIdle {
        #[serde(default)]
        scanout: u32,
        #[serde(default = "default_quiet_ms")]
        quiet_ms: u64,
        #[serde(default = "default_max_ms")]
        max_ms: u64,
        #[serde(default = "default_true")]
        require_new: bool,
    },
    /// Saves a PNG of the current frame and returns its hash and geometry.
    Screenshot {
        #[serde(default)]
        scanout: u32,
        /// Writes the PNG to this path. Without it the response carries the
        /// image as base64, which is convenient for a small crop.
        #[serde(default)]
        path: Option<String>,
        /// Crops to `x,y,width,height` before encoding.
        #[serde(default)]
        crop: Option<Rect>,
    },
    /// Presses, moves or releases one touch point at normalized coordinates.
    Touch {
        #[serde(default)]
        scanout: u32,
        state: TouchStep,
        /// 0..1 across the display. Clamped.
        x: f64,
        /// 0..1 down the display. Clamped.
        y: f64,
        /// Which finger, for multitouch.
        #[serde(default)]
        finger: u16,
    },
    /// Types text with the virtual keyboard.
    ///
    /// Fails on a character the keyboard cannot produce instead of typing
    /// something else.
    Text { text: String },
    /// Sends raw evdev key events, for keys without a text form.
    Keys { codes: Vec<u16> },
    /// Adds or removes display modes by changing the size the guest is offered.
    Resize {
        #[serde(default)]
        scanout: u32,
        width: u32,
        height: u32,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchStep {
    Begin,
    Update,
    End,
}

impl TouchStep {
    pub fn to_state(&self) -> vm_backend::TouchState {
        match self {
            Self::Begin => vm_backend::TouchState::Begin,
            Self::Update => vm_backend::TouchState::Update,
            Self::End => vm_backend::TouchState::End,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

fn default_quiet_ms() -> u64 {
    150
}

fn default_max_ms() -> u64 {
    // Long enough for a guest to redraw a full screen, short enough that an
    // agent notices a wedge.
    5_000
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Hello {
        version: u32,
        displays: Vec<DisplayReply>,
        keyboard: bool,
        touchscreens: usize,
        /// Whether a window is showing the same frames.
        gui: bool,
    },
    State(StateReply),
    WaitIdle(IdleReply),
    Screenshot(ScreenshotReply),
    Touch {
        pressed: bool,
    },
    Text {
        characters: usize,
    },
    Keys {
        codes: usize,
    },
    Resize {
        /// The new size being offered. The guest may keep its current mode.
        width: u32,
        height: u32,
    },
    Error(ErrorReply),
}

#[derive(Debug, Serialize)]
pub struct DisplayReply {
    pub scanout: u32,
    /// The mode the guest is scanning out. This is what a screenshot shows.
    /// Zero until the guest configures the scanout.
    pub width: u32,
    pub height: u32,
    /// The mode the host offers, which a resize changes. The guest chooses
    /// among the offered modes, so this can differ from `width`/`height`.
    pub offered_width: u32,
    pub offered_height: u32,
    pub connected: bool,
}

#[derive(Debug, Serialize)]
pub struct StateReply {
    pub scanout: u32,
    pub width: u32,
    pub height: u32,
    /// Hex SHA-256 of the opaque RGBA image.
    pub sha256: String,
    pub frames: u64,
    /// Whether every pixel has the same colour, i.e. nothing has drawn yet.
    pub uniform: bool,
    pub pressed: bool,
}

#[derive(Debug, Serialize)]
pub struct IdleReply {
    pub frames: u64,
    pub seq: u64,
    pub sha256: String,
    pub timed_out: bool,
    pub damage: Option<DamageReply>,
}

#[derive(Debug, Serialize)]
pub struct DamageReply {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Serialize)]
pub struct ScreenshotReply {
    pub width: u32,
    pub height: u32,
    pub sha256: String,
    pub path: Option<String>,
    /// Only set for captures small enough to be worth inlining.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ErrorReply {
    pub error: String,
}

impl Reply {
    pub fn error(error: impl std::fmt::Display) -> Self {
        Self::Error(ErrorReply {
            error: error.to_string(),
        })
    }
}

/// A full response line, with the request `id` echoed back.
#[derive(Debug, Serialize)]
pub struct Response {
    pub id: Option<u64>,
    #[serde(flatten)]
    pub reply: Reply,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_with_defaults() {
        let request: Request = serde_json::from_str(r#"{"cmd":"wait_idle"}"#).unwrap();
        assert!(matches!(
            request,
            Request::WaitIdle {
                scanout: 0,
                quiet_ms: 150,
                max_ms: 5000,
                require_new: true,
            }
        ));
    }

    #[test]
    fn parses_a_touch_step() {
        let request: Request =
            serde_json::from_str(r#"{"cmd":"touch","state":"begin","x":0.5,"y":0.25}"#).unwrap();
        let Request::Touch {
            scanout,
            state,
            x,
            y,
            finger,
        } = request
        else {
            panic!("expected touch");
        };
        assert_eq!(scanout, 0);
        assert!(matches!(state, TouchStep::Begin));
        assert_eq!((x, y, finger), (0.5, 0.25, 0));
    }

    #[test]
    fn round_trips_a_response() {
        let response = Response {
            id: Some(3),
            reply: Reply::WaitIdle(IdleReply {
                frames: 2,
                seq: 2,
                sha256: "ab".into(),
                timed_out: false,
                damage: None,
            }),
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            json,
            r#"{"id":3,"reply":"wait_idle","frames":2,"seq":2,"sha256":"ab","timed_out":false,"damage":null}"#
        );
    }
}
