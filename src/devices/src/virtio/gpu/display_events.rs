//! The device's `events_read` config field: the worker raises display
//! changes there and the guest acknowledges them through `events_clear`.

use std::sync::Mutex;

use super::protocol::VIRTIO_GPU_EVENT_DISPLAY;

/// Pending `VIRTIO_GPU_EVENT_*` bits, shared by the GPU worker and the device.
///
/// The guest reads the event, asks for the displays and then clears the
/// event, without waiting for the answer. Its clear would also swallow a
/// change that arrived after it read the event, so a change that arrives
/// while the event is pending is held back and raised once the guest clears
/// the event, and the guest asks again.
#[derive(Default)]
pub(crate) struct DisplayEvents(Mutex<State>);

#[derive(Default)]
struct State {
    pending: u32,
    held_change: bool,
}

impl DisplayEvents {
    /// The bits the guest reads from `events_read`.
    pub(crate) fn pending(&self) -> u32 {
        self.0.lock().unwrap().pending
    }

    /// A display changed. The caller raises a configuration change interrupt
    /// whether or not the change is held, so that a guest which missed an
    /// earlier interrupt looks again.
    pub(crate) fn display_changed(&self) {
        let mut state = self.0.lock().unwrap();
        if state.pending & VIRTIO_GPU_EVENT_DISPLAY != 0 {
            state.held_change = true;
        } else {
            state.pending |= VIRTIO_GPU_EVENT_DISPLAY;
        }
    }

    /// The guest wrote `bits` to `events_clear`. Returns whether a held change
    /// is now pending and needs a configuration change interrupt.
    pub(crate) fn clear(&self, bits: u32) -> bool {
        let mut state = self.0.lock().unwrap();
        state.pending &= !bits;
        if state.held_change && state.pending & VIRTIO_GPU_EVENT_DISPLAY == 0 {
            state.held_change = false;
            state.pending |= VIRTIO_GPU_EVENT_DISPLAY;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_clears_a_change() {
        let events = DisplayEvents::default();
        events.display_changed();
        assert_eq!(events.pending(), VIRTIO_GPU_EVENT_DISPLAY);
        assert!(!events.clear(VIRTIO_GPU_EVENT_DISPLAY));
        assert_eq!(events.pending(), 0);
    }

    #[test]
    fn change_before_the_guest_clears_is_raised_after() {
        let events = DisplayEvents::default();
        events.display_changed();
        events.display_changed();
        events.display_changed();
        assert_eq!(events.pending(), VIRTIO_GPU_EVENT_DISPLAY);
        assert!(events.clear(VIRTIO_GPU_EVENT_DISPLAY));
        assert_eq!(events.pending(), VIRTIO_GPU_EVENT_DISPLAY);
        assert!(!events.clear(VIRTIO_GPU_EVENT_DISPLAY));
        assert_eq!(events.pending(), 0);
    }

    #[test]
    fn clearing_other_bits_keeps_a_change_held() {
        let events = DisplayEvents::default();
        events.display_changed();
        events.display_changed();
        assert!(!events.clear(!VIRTIO_GPU_EVENT_DISPLAY));
        assert_eq!(events.pending(), VIRTIO_GPU_EVENT_DISPLAY);
        assert!(events.clear(VIRTIO_GPU_EVENT_DISPLAY));
    }
}
