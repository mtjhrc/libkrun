//! Linux input constants, the key set the virtual keyboard supports, and text
//! to key-event translation.

use krun_input::write_bitmap;

pub use krun::InputEvent;
use krun::InputEventType;

// Bus types (from <linux/input.h>)
pub const BUS_VIRTUAL: u16 = 0x00;

// Input properties (from <linux/input.h>)
pub const INPUT_PROP_DIRECT: u16 = 0x01;

pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_KPASTERISK: u16 = 55;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_NUMLOCK: u16 = 69;
pub const KEY_SCROLLLOCK: u16 = 70;
pub const KEY_KP7: u16 = 71;
pub const KEY_KP8: u16 = 72;
pub const KEY_KP9: u16 = 73;
pub const KEY_KPMINUS: u16 = 74;
pub const KEY_KP4: u16 = 75;
pub const KEY_KP5: u16 = 76;
pub const KEY_KP6: u16 = 77;
pub const KEY_KPPLUS: u16 = 78;
pub const KEY_KP1: u16 = 79;
pub const KEY_KP2: u16 = 80;
pub const KEY_KP3: u16 = 81;
pub const KEY_KP0: u16 = 82;
pub const KEY_KPDOT: u16 = 83;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_KPSLASH: u16 = 98;
pub const KEY_SYSRQ: u16 = 99;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;
pub const KEY_POWER: u16 = 116;
pub const KEY_MUTE: u16 = 113;
pub const KEY_VOLUMEDOWN: u16 = 114;
pub const KEY_VOLUMEUP: u16 = 115;
pub const KEY_PAUSE: u16 = 119;
pub const KEY_MENU: u16 = 139;
pub const KEY_BACK: u16 = 158;
pub const KEY_HOMEPAGE: u16 = 172;
pub const KEY_PRINT: u16 = 210;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const BTN_TOUCH: u16 = 0x14a;

pub const ABS_MT_SLOT: u16 = 0x2f;
pub const ABS_MT_POSITION_X: u16 = 0x35;
pub const ABS_MT_POSITION_Y: u16 = 0x36;
pub const ABS_MT_TOOL_TYPE: u16 = 0x37;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;

pub const SYN_REPORT: u16 = 0x00;

pub const KEYBOARD_DEVICE_NAME: &[u8] = b"libkrun Virtual Keyboard";
pub const KEYBOARD_SERIAL_NAME: &[u8] = b"KRUN-KBD";
pub const KEYBOARD_PRODUCT_ID: u16 = 0x0001;
pub const TOUCHSCREEN_DEVICE_NAME: &[u8] = b"libkrun Touchscreen";
pub const TOUCHSCREEN_SERIAL_NAME: &[u8] = b"KRUN-TOUCH";
pub const TOUCHSCREEN_PRODUCT_ID: u16 = 0x0003;

pub const SUPPORTED_KEYBOARD_KEYS: &[u16] = &[
    KEY_ESC,
    KEY_1,
    KEY_2,
    KEY_3,
    KEY_4,
    KEY_5,
    KEY_6,
    KEY_7,
    KEY_8,
    KEY_9,
    KEY_0,
    KEY_MINUS,
    KEY_EQUAL,
    KEY_BACKSPACE,
    KEY_TAB,
    KEY_Q,
    KEY_W,
    KEY_E,
    KEY_R,
    KEY_T,
    KEY_Y,
    KEY_U,
    KEY_I,
    KEY_O,
    KEY_P,
    KEY_LEFTBRACE,
    KEY_RIGHTBRACE,
    KEY_ENTER,
    KEY_LEFTCTRL,
    KEY_A,
    KEY_S,
    KEY_D,
    KEY_F,
    KEY_G,
    KEY_H,
    KEY_J,
    KEY_K,
    KEY_L,
    KEY_SEMICOLON,
    KEY_APOSTROPHE,
    KEY_GRAVE,
    KEY_LEFTSHIFT,
    KEY_BACKSLASH,
    KEY_Z,
    KEY_X,
    KEY_C,
    KEY_V,
    KEY_B,
    KEY_N,
    KEY_M,
    KEY_COMMA,
    KEY_DOT,
    KEY_SLASH,
    KEY_RIGHTSHIFT,
    KEY_KPASTERISK,
    KEY_LEFTALT,
    KEY_SPACE,
    KEY_CAPSLOCK,
    KEY_F1,
    KEY_F2,
    KEY_F3,
    KEY_F4,
    KEY_F5,
    KEY_F6,
    KEY_F7,
    KEY_F8,
    KEY_F9,
    KEY_F10,
    KEY_NUMLOCK,
    KEY_SCROLLLOCK,
    KEY_KP7,
    KEY_KP8,
    KEY_KP9,
    KEY_KPMINUS,
    KEY_KP4,
    KEY_KP5,
    KEY_KP6,
    KEY_KPPLUS,
    KEY_KP1,
    KEY_KP2,
    KEY_KP3,
    KEY_KP0,
    KEY_KPDOT,
    KEY_F11,
    KEY_F12,
    KEY_KPENTER,
    KEY_RIGHTCTRL,
    KEY_KPSLASH,
    KEY_SYSRQ,
    KEY_RIGHTALT,
    KEY_HOME,
    KEY_UP,
    KEY_PAGEUP,
    KEY_LEFT,
    KEY_RIGHT,
    KEY_END,
    KEY_DOWN,
    KEY_PAGEDOWN,
    KEY_INSERT,
    KEY_DELETE,
    KEY_PAUSE,
    KEY_MENU,
    KEY_PRINT,
    KEY_POWER,
    KEY_HOMEPAGE,
    KEY_MUTE,
    KEY_VOLUMEDOWN,
    KEY_VOLUMEUP,
    KEY_BACK,
];

/// Writes the supported key set into `bitmap` and returns its length.
pub fn key_bitmap(bitmap: &mut [u8]) -> u8 {
    write_bitmap(bitmap, SUPPORTED_KEYBOARD_KEYS)
}

/// Whether the virtual keyboard can emit `code`.
pub fn supports_key(code: u16) -> bool {
    SUPPORTED_KEYBOARD_KEYS.contains(&code)
}

fn key_event(type_: InputEventType, code: u16, value: i32) -> InputEvent {
    InputEvent {
        type_: type_ as u16,
        code,
        value,
    }
}

fn syn() -> InputEvent {
    key_event(InputEventType::Syn, SYN_REPORT, 0)
}

/// Translates a key press and release, with a SYN after each.
pub fn key_events(code: u16) -> Vec<InputEvent> {
    vec![
        key_event(InputEventType::Key, code, 1),
        syn(),
        key_event(InputEventType::Key, code, 0),
        syn(),
    ]
}

/// The key code and whether shift is needed to type `character`.
///
/// Only the US layout the keyboard's key set describes is supported; anything
/// else is rejected so a caller cannot silently type the wrong text.
///
/// The table is explicit because evdev's letter codes are in QWERTY order, not
/// alphabetical: `A` is 30 but `B` is 48 and `Y` is 21, so arithmetic on the
/// character value produces the wrong key.
pub fn key_for_char(character: char) -> Option<(u16, bool)> {
    let plain = |code| Some((code, false));
    let shifted = |code| Some((code, true));
    match character {
        'a' => plain(KEY_A),
        'b' => plain(KEY_B),
        'c' => plain(KEY_C),
        'd' => plain(KEY_D),
        'e' => plain(KEY_E),
        'f' => plain(KEY_F),
        'g' => plain(KEY_G),
        'h' => plain(KEY_H),
        'i' => plain(KEY_I),
        'j' => plain(KEY_J),
        'k' => plain(KEY_K),
        'l' => plain(KEY_L),
        'm' => plain(KEY_M),
        'n' => plain(KEY_N),
        'o' => plain(KEY_O),
        'p' => plain(KEY_P),
        'q' => plain(KEY_Q),
        'r' => plain(KEY_R),
        's' => plain(KEY_S),
        't' => plain(KEY_T),
        'u' => plain(KEY_U),
        'v' => plain(KEY_V),
        'w' => plain(KEY_W),
        'x' => plain(KEY_X),
        'y' => plain(KEY_Y),
        'z' => plain(KEY_Z),
        'A' => shifted(KEY_A),
        'B' => shifted(KEY_B),
        'C' => shifted(KEY_C),
        'D' => shifted(KEY_D),
        'E' => shifted(KEY_E),
        'F' => shifted(KEY_F),
        'G' => shifted(KEY_G),
        'H' => shifted(KEY_H),
        'I' => shifted(KEY_I),
        'J' => shifted(KEY_J),
        'K' => shifted(KEY_K),
        'L' => shifted(KEY_L),
        'M' => shifted(KEY_M),
        'N' => shifted(KEY_N),
        'O' => shifted(KEY_O),
        'P' => shifted(KEY_P),
        'Q' => shifted(KEY_Q),
        'R' => shifted(KEY_R),
        'S' => shifted(KEY_S),
        'T' => shifted(KEY_T),
        'U' => shifted(KEY_U),
        'V' => shifted(KEY_V),
        'W' => shifted(KEY_W),
        'X' => shifted(KEY_X),
        'Y' => shifted(KEY_Y),
        'Z' => shifted(KEY_Z),
        '0' => plain(KEY_0),
        '1' => plain(KEY_1),
        '2' => plain(KEY_2),
        '3' => plain(KEY_3),
        '4' => plain(KEY_4),
        '5' => plain(KEY_5),
        '6' => plain(KEY_6),
        '7' => plain(KEY_7),
        '8' => plain(KEY_8),
        '9' => plain(KEY_9),
        ' ' => plain(KEY_SPACE),
        '\n' => plain(KEY_ENTER),
        '\t' => plain(KEY_TAB),
        '-' => plain(KEY_MINUS),
        '=' => plain(KEY_EQUAL),
        '[' => plain(KEY_LEFTBRACE),
        ']' => plain(KEY_RIGHTBRACE),
        '\\' => plain(KEY_BACKSLASH),
        ';' => plain(KEY_SEMICOLON),
        '\'' => plain(KEY_APOSTROPHE),
        ',' => plain(KEY_COMMA),
        '.' => plain(KEY_DOT),
        '/' => plain(KEY_SLASH),
        '`' => plain(KEY_GRAVE),
        '_' => shifted(KEY_MINUS),
        '+' => shifted(KEY_EQUAL),
        '{' => shifted(KEY_LEFTBRACE),
        '}' => shifted(KEY_RIGHTBRACE),
        '|' => shifted(KEY_BACKSLASH),
        ':' => shifted(KEY_SEMICOLON),
        '"' => shifted(KEY_APOSTROPHE),
        '<' => shifted(KEY_COMMA),
        '>' => shifted(KEY_DOT),
        '?' => shifted(KEY_SLASH),
        '~' => shifted(KEY_GRAVE),
        '!' => shifted(KEY_1),
        '@' => shifted(KEY_2),
        '#' => shifted(KEY_3),
        '$' => shifted(KEY_4),
        '%' => shifted(KEY_5),
        '^' => shifted(KEY_6),
        '&' => shifted(KEY_7),
        '*' => shifted(KEY_8),
        '(' => shifted(KEY_9),
        ')' => shifted(KEY_0),
        _ => None,
    }
}

/// The events that type `text`. Fails on a character the keyboard cannot type.
pub fn text_events(text: &str) -> Result<Vec<InputEvent>, char> {
    let mut events = Vec::with_capacity(text.len() * 4);
    for character in text.chars() {
        let Some((code, shifted)) = key_for_char(character) else {
            return Err(character);
        };
        if shifted {
            events.push(key_event(InputEventType::Key, KEY_LEFTSHIFT, 1));
        }
        events.push(key_event(InputEventType::Key, code, 1));
        events.push(syn());
        events.push(key_event(InputEventType::Key, code, 0));
        if shifted {
            events.push(key_event(InputEventType::Key, KEY_LEFTSHIFT, 0));
        }
        events.push(syn());
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(events: &[InputEvent]) -> Vec<(u16, u16, i32)> {
        events
            .iter()
            .map(|event| (event.type_, event.code, event.value))
            .collect()
    }

    #[test]
    fn types_shifted_characters_with_shift_held() {
        let events = text_events("A!").unwrap();
        assert_eq!(
            codes(&events),
            [
                (InputEventType::Key as u16, KEY_LEFTSHIFT, 1),
                (InputEventType::Key as u16, KEY_A, 1),
                (InputEventType::Syn as u16, SYN_REPORT, 0),
                (InputEventType::Key as u16, KEY_A, 0),
                (InputEventType::Key as u16, KEY_LEFTSHIFT, 0),
                (InputEventType::Syn as u16, SYN_REPORT, 0),
                (InputEventType::Key as u16, KEY_LEFTSHIFT, 1),
                (InputEventType::Key as u16, KEY_1, 1),
                (InputEventType::Syn as u16, SYN_REPORT, 0),
                (InputEventType::Key as u16, KEY_1, 0),
                (InputEventType::Key as u16, KEY_LEFTSHIFT, 0),
                (InputEventType::Syn as u16, SYN_REPORT, 0),
            ]
        );
    }

    /// The evdev codes for a US layout. Letters are QWERTY-ordered, so this is
    /// the table a positional mapping has to agree with.
    #[test]
    fn letters_map_to_qwerty_evdev_codes() {
        let expected = [
            ('q', KEY_Q),
            ('w', KEY_W),
            ('e', KEY_E),
            ('r', KEY_R),
            ('t', KEY_T),
            ('y', KEY_Y),
            ('u', KEY_U),
            ('i', KEY_I),
            ('o', KEY_O),
            ('p', KEY_P),
            ('a', KEY_A),
            ('s', KEY_S),
            ('d', KEY_D),
            ('f', KEY_F),
            ('g', KEY_G),
            ('h', KEY_H),
            ('j', KEY_J),
            ('k', KEY_K),
            ('l', KEY_L),
            ('z', KEY_Z),
            ('x', KEY_X),
            ('c', KEY_C),
            ('v', KEY_V),
            ('b', KEY_B),
            ('n', KEY_N),
            ('m', KEY_M),
        ];
        for (character, code) in expected {
            assert_eq!(
                key_for_char(character),
                Some((code, false)),
                "{character} must map to evdev {code}"
            );
        }
        // Spot-check the values a positional mapping gets wrong.
        assert_eq!(key_for_char('y'), Some((21, false)));
        assert_eq!(key_for_char('b'), Some((48, false)));
        assert_eq!(key_for_char('x'), Some((45, false)));
        assert_eq!(key_for_char('Y'), Some((21, true)));
    }

    #[test]
    fn every_character_round_trips_through_its_code() {
        for character in ' '..='~' {
            let (code, shifted) = key_for_char(character).expect("printable ASCII");
            assert!(supports_key(code));
            let events = text_events(&character.to_string()).unwrap();
            assert!(
                events.iter().any(|event| event.code == code),
                "{character:?} should produce code {code}"
            );
            let has_shift = events.iter().any(|event| event.code == KEY_LEFTSHIFT);
            assert_eq!(has_shift, shifted, "{character:?} shift mismatch");
        }
    }

    #[test]
    fn rejects_characters_outside_the_keyboard() {
        assert!(text_events("€").is_err());
        assert!(text_events("ž").is_err());
    }

    #[test]
    fn every_mapped_key_is_advertised() {
        for character in (' '..='~').filter(|c| key_for_char(*c).is_some()) {
            let (code, _) = key_for_char(character).unwrap();
            assert!(
                supports_key(code),
                "{character:?} maps to unadvertised {code}"
            );
        }
    }
}
