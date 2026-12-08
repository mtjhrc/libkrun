//! Input devices: the event channels an embedder writes to, and the backend the
//! guest reads from.
//!
//! Both a GUI and an agent write into the same channel for a device, so a human
//! and an automated driver can operate the same guest.

use super::axis::{Axis, DisplayInputOptions, MAX_FINGERS, TouchArea, TouchScreenOptions};
use super::keys::{
    ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_SLOT, ABS_MT_TOOL_TYPE, ABS_MT_TRACKING_ID, ABS_X,
    ABS_Y, BTN_TOUCH, BUS_VIRTUAL, INPUT_PROP_DIRECT, KEYBOARD_DEVICE_NAME, KEYBOARD_PRODUCT_ID,
    KEYBOARD_SERIAL_NAME, TOUCHSCREEN_DEVICE_NAME, TOUCHSCREEN_PRODUCT_ID, TOUCHSCREEN_SERIAL_NAME,
    key_bitmap,
};
use krun::{
    InputAbsInfo, InputBackendError, InputDeviceIds, InputEvent, InputEventType, InputEventsImpl,
    InputQueryConfig,
};
use krun_input::write_bitmap;
use std::cmp::{max, min};
use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use utils::pollable_channel::{PollableChannelReciever, PollableChannelSender, pollable_channel};

pub const KRUN_VENDOR_ID: u16 = u16::from_le_bytes(*b"RH");

/// The end an embedder writes input to.
#[derive(Clone)]
pub struct InputSenders {
    senders: Arc<[PollableChannelSender<InputEvent>]>,
}

impl InputSenders {
    /// Builds a set of senders, for an embedder that owns its channels.
    pub fn from_senders(senders: Vec<PollableChannelSender<InputEvent>>) -> Self {
        Self {
            senders: senders.into(),
        }
    }

    /// The sender for the device at `index`.
    pub fn get(&self, index: usize) -> Option<&PollableChannelSender<InputEvent>> {
        self.senders.get(index)
    }

    pub fn len(&self) -> usize {
        self.senders.len()
    }

    pub fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }

    /// Sends the same events to every device, for a broadcast such as a global
    /// key binding.
    pub fn send_all(&self, events: impl IntoIterator<Item = InputEvent>) {
        let events: Vec<InputEvent> = events.into_iter().collect();
        for sender in self.senders.iter() {
            let _ = sender.send_many(events.iter().copied());
        }
    }
}

/// The events backend the guest device reads.
pub struct InputPort {
    rx: PollableChannelReciever<InputEvent>,
}

impl InputEventsImpl for InputPort {
    fn get_read_notify_fd(&self) -> Result<BorrowedFd<'_>, InputBackendError> {
        Ok(self.rx.as_fd())
    }

    fn next_event(&mut self) -> Result<Option<InputEvent>, InputBackendError> {
        match self.rx.try_recv() {
            Ok(Some(event)) => Ok(Some(event)),
            Ok(None) => Ok(None),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(_) => Err(InputBackendError::InternalError),
        }
    }
}

/// One input device: its configuration, its event endpoint, and the sender an
/// embedder writes to.
pub struct InputDeviceSpec {
    pub config: InputConfig,
    pub port: InputPort,
    pub sender: PollableChannelSender<InputEvent>,
}

/// Creates an input device for each requested one.
///
/// `keyboard` adds the virtual keyboard first, then one touchscreen per entry
/// of `per_display_inputs`, indexed by display id.
pub fn create_inputs(
    keyboard: bool,
    per_display_inputs: Vec<Vec<DisplayInputOptions>>,
) -> std::io::Result<(InputSenders, Vec<InputDeviceSpec>)> {
    let mut senders = Vec::new();
    let mut specs = Vec::new();

    let mut add = |config: InputConfig| -> std::io::Result<()> {
        let (sender, port) =
            pollable_channel().map_err(|e| std::io::Error::other(format!("input channel: {e}")))?;
        senders.push(sender.clone());
        specs.push(InputDeviceSpec {
            config,
            port: InputPort { rx: port },
            sender,
        });
        Ok(())
    };

    if keyboard {
        add(InputConfig::Keyboard)?;
    }

    for inputs in per_display_inputs {
        for options in inputs {
            match options {
                DisplayInputOptions::TouchScreen(options) => {
                    add(InputConfig::TouchScreen(options))?;
                }
            }
        }
    }

    Ok((
        InputSenders {
            senders: senders.into(),
        },
        specs,
    ))
}

/// The device properties the guest reads through the input device.
#[derive(Clone)]
pub enum InputConfig {
    Keyboard,
    TouchScreen(TouchScreenOptions),
}

impl InputQueryConfig for InputConfig {
    fn query_device_name(&self, name_buf: &mut [u8]) -> Result<u8, InputBackendError> {
        let name = match self {
            Self::Keyboard => KEYBOARD_DEVICE_NAME,
            Self::TouchScreen(options) => options
                .device_name
                .as_deref()
                .map(str::as_bytes)
                .unwrap_or(TOUCHSCREEN_DEVICE_NAME),
        };
        Ok(copy_bytes(name, name_buf))
    }

    fn query_serial_name(&self, name_buf: &mut [u8]) -> Result<u8, InputBackendError> {
        let name = match self {
            Self::Keyboard => KEYBOARD_SERIAL_NAME,
            Self::TouchScreen(_) => TOUCHSCREEN_SERIAL_NAME,
        };
        Ok(copy_bytes(name, name_buf))
    }

    fn query_device_ids(&self, ids: &mut InputDeviceIds) -> Result<(), InputBackendError> {
        *ids = InputDeviceIds {
            bustype: BUS_VIRTUAL,
            vendor: KRUN_VENDOR_ID,
            product: match self {
                Self::Keyboard => KEYBOARD_PRODUCT_ID,
                Self::TouchScreen(_) => TOUCHSCREEN_PRODUCT_ID,
            },
            version: 1,
        };
        Ok(())
    }

    fn query_event_capabilities(
        &self,
        event_type: u8,
        bitmap_buf: &mut [u8],
    ) -> Result<u8, InputBackendError> {
        let event_type = [
            InputEventType::Syn,
            InputEventType::Key,
            InputEventType::Rel,
            InputEventType::Abs,
            InputEventType::Msc,
            InputEventType::Sw,
            InputEventType::Led,
            InputEventType::Snd,
            InputEventType::Rep,
        ]
        .into_iter()
        .find(|candidate| *candidate as u8 == event_type)
        .ok_or(InputBackendError::InvalidParam)?;

        match (self, event_type) {
            (Self::Keyboard, InputEventType::Syn) => Ok(key_bitmap(bitmap_buf)),
            (Self::Keyboard, InputEventType::Key) => Ok(key_bitmap(bitmap_buf)),
            (Self::Keyboard, InputEventType::Rep) => Ok(write_bitmap(bitmap_buf, &[])),
            (Self::TouchScreen(options), InputEventType::Key) if options.emit_non_mt => {
                Ok(write_bitmap(bitmap_buf, &[BTN_TOUCH]))
            }
            (Self::TouchScreen(options), InputEventType::Abs) => {
                let mut len = 0;
                if options.emit_non_mt {
                    len = write_bitmap(bitmap_buf, &[ABS_X, ABS_Y]);
                }
                if options.emit_mt {
                    len = max(
                        len,
                        write_bitmap(
                            bitmap_buf,
                            &[
                                ABS_MT_SLOT,
                                ABS_MT_TRACKING_ID,
                                ABS_MT_POSITION_X,
                                ABS_MT_POSITION_Y,
                            ],
                        ),
                    );
                }
                Ok(len)
            }
            _ => Ok(0),
        }
    }

    fn query_abs_info(
        &self,
        abs_axis: u8,
        abs_info: &mut InputAbsInfo,
    ) -> Result<(), InputBackendError> {
        let Self::TouchScreen(options) = self else {
            return Ok(());
        };
        match u16::from(abs_axis) {
            ABS_MT_SLOT => {
                *abs_info = InputAbsInfo {
                    min: 0,
                    max: MAX_FINGERS as i32,
                    fuzz: 0,
                    flat: 0,
                    res: 0,
                };
            }
            ABS_MT_TOOL_TYPE => {
                *abs_info = InputAbsInfo {
                    min: 0,
                    max: 2,
                    fuzz: 0,
                    flat: 0,
                    res: 0,
                };
            }
            ABS_MT_POSITION_X if options.emit_mt => *abs_info = options.area.x.into(),
            ABS_MT_POSITION_Y if options.emit_mt => *abs_info = options.area.y.into(),
            ABS_X if options.emit_non_mt => *abs_info = options.area.x.into(),
            ABS_Y if options.emit_non_mt => *abs_info = options.area.y.into(),
            ABS_MT_TRACKING_ID => {
                *abs_info = InputAbsInfo {
                    min: 0,
                    max: i32::from(u16::MAX),
                    fuzz: 0,
                    flat: 0,
                    res: 0,
                };
            }
            _ => (),
        };
        Ok(())
    }

    fn query_properties(&self, properties: &mut [u8]) -> Result<u8, InputBackendError> {
        let active = match self {
            Self::Keyboard => &[][..],
            Self::TouchScreen(_) => &[INPUT_PROP_DIRECT][..],
        };
        Ok(write_bitmap(properties, active))
    }
}

fn copy_bytes(source: &[u8], destination: &mut [u8]) -> u8 {
    let len = min(source.len(), destination.len());
    destination[..len].copy_from_slice(&source[..len]);
    len as u8
}

/// Converts a normalized (0..1) point to the touch axis of `area`.
pub fn map_position(area: TouchArea, (x, y): (f64, f64)) -> (i32, i32) {
    let TouchArea {
        x: Axis {
            min: min_x,
            max: max_x,
            ..
        },
        y: Axis {
            min: min_y,
            max: max_y,
            ..
        },
    } = area;
    let mapped_x = x * (f64::from(max_x) - f64::from(min_x)) + f64::from(min_x);
    let mapped_y = y * (f64::from(max_y) - f64::from(min_y)) + f64::from(min_y);
    (
        (mapped_x.round() as i32).clamp(min_x, max_x),
        (mapped_y.round() as i32).clamp(min_y, max_y),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_normalized_points_into_the_axis() {
        let area = TouchArea {
            x: Axis {
                min: 0,
                max: 100,
                ..Default::default()
            },
            y: Axis {
                min: 0,
                max: 200,
                ..Default::default()
            },
        };
        assert_eq!(map_position(area, (0.5, 0.25)), (50, 50));
        assert_eq!(map_position(area, (-1.0, 2.0)), (0, 200));
    }
}
