//! Turns begin/update/end gestures into evdev multitouch events.
//!
//! One `TouchInjector` per touchscreen device. It is the only place where touch
//! geometry becomes evdev events, so a human dragging a finger, a human
//! clicking with a mouse and an agent clicking over the socket all produce the
//! same stream for the same gesture.

use super::axis::{MAX_FINGERS, TouchArea, TouchScreenOptions};
use super::input::map_position;
use super::keys::{
    ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_SLOT, ABS_MT_TRACKING_ID, ABS_X, ABS_Y, BTN_TOUCH,
    SYN_REPORT,
};
use krun::{InputEvent, InputEventType};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TouchState {
    Begin,
    Update,
    End,
}

#[derive(Debug)]
struct Finger {
    pos: (i32, i32),
}

pub struct TouchInjector {
    options: TouchScreenOptions,
    fingers: [Option<Finger>; MAX_FINGERS],
    active_finger: Option<u16>,
    next_tracking_id: u16,
    synced_finger_zero: (i32, i32),
    queue: Vec<InputEvent>,
    /// Set while an update is buffered and not yet flushed, so a caller that
    /// coalesces motion emits at most one SYN per flush.
    deferred_sync: bool,
}

impl TouchInjector {
    pub fn new(options: TouchScreenOptions) -> Self {
        Self {
            options,
            fingers: [const { None }; MAX_FINGERS],
            active_finger: None,
            next_tracking_id: 0,
            synced_finger_zero: (0, 0),
            queue: Vec::new(),
            deferred_sync: false,
        }
    }

    pub fn options(&self) -> &TouchScreenOptions {
        &self.options
    }

    pub fn area(&self) -> TouchArea {
        self.options.area
    }

    /// Records a gesture step for finger slot `finger` and returns the events
    /// to send.
    ///
    /// The caller may hold them until the end of a burst and then call
    /// [`TouchInjector::flush`], which is what the window does for motion
    /// events that arrive faster than the guest needs them.
    pub fn step(
        &mut self,
        finger: u16,
        state: TouchState,
        position: (f64, f64),
    ) -> Vec<InputEvent> {
        // A single-touch device has only finger 0.
        let finger = if self.options.emit_mt { finger } else { 0 };
        let finger = (finger as usize).min(MAX_FINGERS - 1) as u16;
        let (x, y) = map_position(self.options.area, position);

        match state {
            TouchState::Begin => {
                if self.options.emit_mt {
                    if self.active_finger != Some(finger) {
                        self.push_abs(ABS_MT_SLOT, i32::from(finger));
                        self.active_finger = Some(finger);
                    }
                    self.next_tracking_id = self.next_tracking_id.wrapping_add(1);
                    self.fingers[finger as usize] = Some(Finger { pos: (x, y) });
                    self.push_abs(ABS_MT_TRACKING_ID, i32::from(self.next_tracking_id));
                    self.push_abs(ABS_MT_POSITION_X, x);
                    self.push_abs(ABS_MT_POSITION_Y, y);
                } else {
                    self.fingers[0] = Some(Finger { pos: (x, y) });
                }
                if self.options.emit_non_mt {
                    self.push_abs(ABS_X, x);
                    self.push_abs(ABS_Y, y);
                    self.push_key(BTN_TOUCH, 1);
                }
                self.flush()
            }
            TouchState::Update => {
                if self.fingers[finger as usize].is_none() {
                    // An update without a begin is the first contact of a
                    // mouse-driven gesture, which starts as a press.
                    return self.step(finger, TouchState::Begin, position);
                }
                let previous = self.fingers[finger as usize].as_ref().map(|f| f.pos);
                self.fingers[finger as usize].as_mut().unwrap().pos = (x, y);

                if self.options.emit_mt {
                    if self.active_finger != Some(finger) {
                        self.push_abs(ABS_MT_SLOT, i32::from(finger));
                        self.active_finger = Some(finger);
                    }
                    if previous != Some((x, y)) {
                        self.push_abs(ABS_MT_POSITION_X, x);
                        self.push_abs(ABS_MT_POSITION_Y, y);
                    }
                }
                if self.options.emit_non_mt && previous != Some((x, y)) {
                    self.push_abs(ABS_X, x);
                    self.push_abs(ABS_Y, y);
                }
                if self.queue.is_empty() {
                    return Vec::new();
                }
                self.deferred_sync = true;
                Vec::new()
            }
            TouchState::End => {
                let ended = self.fingers[finger as usize].take();
                if self.options.emit_mt {
                    if ended.is_some() && self.active_finger != Some(finger) {
                        self.push_abs(ABS_MT_SLOT, i32::from(finger));
                        self.active_finger = Some(finger);
                    }
                    if ended.is_some() {
                        self.push_abs(ABS_MT_TRACKING_ID, -1);
                    }
                }
                if self.options.emit_non_mt && ended.is_some() {
                    self.push_key(BTN_TOUCH, 0);
                }
                self.flush()
            }
        }
    }

    /// Emits the buffered events and their SYN.
    pub fn flush(&mut self) -> Vec<InputEvent> {
        if !self.queue.is_empty() {
            self.queue.push(syn());
        }
        self.deferred_sync = false;

        // The non-mt axes are re-sent after the SYN when finger 0 moved, which
        // is the ordering the guest's stack expects for mouse-driven touches.
        if self.options.emit_non_mt
            && let Some((x, y)) = self.fingers[0]
                .as_ref()
                .map(|finger| finger.pos)
                .filter(|pos| *pos != self.synced_finger_zero)
        {
            self.synced_finger_zero = (x, y);
            self.push_abs(ABS_X, x);
            self.push_abs(ABS_Y, y);
        }

        std::mem::take(&mut self.queue)
    }

    /// Whether an update is buffered and a flush is owed.
    pub fn wants_flush(&self) -> bool {
        self.deferred_sync
    }

    pub fn is_pressed(&self) -> bool {
        self.fingers.iter().any(Option::is_some)
    }

    fn push_abs(&mut self, code: u16, value: i32) {
        self.queue.push(InputEvent {
            type_: InputEventType::Abs as u16,
            code,
            value,
        });
    }

    fn push_key(&mut self, code: u16, value: i32) {
        self.queue.push(InputEvent {
            type_: InputEventType::Key as u16,
            code,
            value,
        });
    }
}

fn syn() -> InputEvent {
    InputEvent {
        type_: InputEventType::Syn as u16,
        code: SYN_REPORT,
        value: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::super::axis::Axis;
    use super::*;

    fn options(emit_mt: bool, emit_non_mt: bool) -> TouchScreenOptions {
        TouchScreenOptions {
            area: TouchArea {
                x: Axis {
                    min: 0,
                    max: 1000,
                    ..Default::default()
                },
                y: Axis {
                    min: 0,
                    max: 2000,
                    ..Default::default()
                },
            },
            emit_mt,
            emit_non_mt,
            triggered_by_mouse: true,
            device_name: None,
        }
    }

    fn codes(events: &[InputEvent]) -> Vec<(u16, i32)> {
        events.iter().map(|e| (e.code, e.value)).collect()
    }

    #[test]
    fn a_click_is_begin_update_end() {
        let mut injector = TouchInjector::new(options(true, false));
        assert_eq!(
            codes(&injector.step(0, TouchState::Begin, (0.5, 0.5))),
            [
                (ABS_MT_SLOT, 0),
                (ABS_MT_TRACKING_ID, 1),
                (ABS_MT_POSITION_X, 500),
                (ABS_MT_POSITION_Y, 1000),
                (SYN_REPORT, 0),
            ]
        );
        assert!(injector.step(0, TouchState::Update, (0.6, 0.4)).is_empty());
        assert!(injector.wants_flush());
        assert_eq!(
            codes(&injector.flush()),
            [
                (ABS_MT_POSITION_X, 600),
                (ABS_MT_POSITION_Y, 800),
                (SYN_REPORT, 0),
            ]
        );
        assert_eq!(
            codes(&injector.step(0, TouchState::End, (0.6, 0.4))),
            [(ABS_MT_TRACKING_ID, -1), (SYN_REPORT, 0)]
        );
        assert!(!injector.is_pressed());
    }

    #[test]
    fn non_mt_touch_uses_btn_touch() {
        let mut injector = TouchInjector::new(options(false, true));
        let begin = injector.step(0, TouchState::Begin, (0.25, 0.75));
        // The axes are re-sent after the SYN once finger 0 moves, which is the
        // ordering a mouse-driven touchscreen needs.
        assert_eq!(
            codes(&begin),
            [
                (ABS_X, 250),
                (ABS_Y, 1500),
                (BTN_TOUCH, 1),
                (SYN_REPORT, 0),
                (ABS_X, 250),
                (ABS_Y, 1500),
            ]
        );
        let end = injector.step(0, TouchState::End, (0.25, 0.75));
        assert_eq!(codes(&end), [(BTN_TOUCH, 0), (SYN_REPORT, 0)]);
    }

    #[test]
    fn a_second_contact_gets_a_new_tracking_id() {
        let mut injector = TouchInjector::new(options(true, false));
        injector.step(0, TouchState::Begin, (0.1, 0.1));
        injector.step(0, TouchState::End, (0.1, 0.1));
        let begin = injector.step(0, TouchState::Begin, (0.1, 0.1));
        assert!(codes(&begin).contains(&(ABS_MT_TRACKING_ID, 2)));
    }

    #[test]
    fn two_fingers_use_distinct_slots() {
        let mut injector = TouchInjector::new(options(true, false));
        injector.step(0, TouchState::Begin, (0.1, 0.1));
        let second = injector.step(1, TouchState::Begin, (0.9, 0.9));
        assert_eq!(
            codes(&second),
            [
                (ABS_MT_SLOT, 1),
                (ABS_MT_TRACKING_ID, 2),
                (ABS_MT_POSITION_X, 900),
                (ABS_MT_POSITION_Y, 1800),
                (SYN_REPORT, 0),
            ]
        );
    }

    #[test]
    fn single_touch_maps_every_finger_to_zero() {
        let mut injector = TouchInjector::new(options(false, true));
        injector.step(3, TouchState::Begin, (0.5, 0.5));
        assert!(injector.is_pressed());
        assert!(codes(&injector.step(3, TouchState::End, (0.5, 0.5))).contains(&(BTN_TOUCH, 0)));
    }
}
