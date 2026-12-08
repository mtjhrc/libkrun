//! Drives the display backend and the control socket the way the GPU device and
//! an agent do, without booting a guest.
//!
//! This is the regression test for the parts that make a screenshot trustworthy:
//! a frame presented by the device is the frame the socket serves, two live
//! frames never share a buffer, and `wait_idle` cannot be satisfied by a frame
//! that predates the input.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use vm_agent::AgentControl;
use vm_backend::{
    AgentDisplayFactory, Axis, DisplayInputOptions, DisplaySettings, SharedState, TouchArea,
    TouchInjector, TouchScreenOptions, TouchState, create_inputs,
};

use krun::DisplayBackend;
use krun::ResourceFormat;

fn settings() -> DisplaySettings {
    DisplaySettings {
        width: 64,
        height: 48,
        refresh_rate: Some(60),
        physical_size: None,
    }
}

fn touch_options() -> TouchScreenOptions {
    TouchScreenOptions {
        area: TouchArea {
            x: Axis {
                min: 0,
                max: 1000,
                ..Default::default()
            },
            y: Axis {
                min: 0,
                max: 1000,
                ..Default::default()
            },
        },
        emit_mt: true,
        emit_non_mt: false,
        triggered_by_mouse: true,
        device_name: None,
    }
}

/// Fills a frame with a single colour.
fn paint(backend: &mut impl DisplayBackend, scanout: u32, pixel: [u8; 4]) {
    let frame = backend.alloc_frame(scanout).unwrap();
    for chunk in backend.frame_buffer(frame).unwrap().as_chunks_mut::<4>().0 {
        chunk.copy_from_slice(&pixel);
    }
    backend.present_frame(scanout, frame, None).unwrap();
}

struct Fixture {
    backend: vm_backend::AgentDisplay,
    shared: Arc<SharedState>,
    specs: Vec<vm_backend::InputDeviceSpec>,
}

fn fixture() -> Fixture {
    let mut factory = AgentDisplayFactory::new(vec![settings()]).unwrap();
    let backend = match krun::DisplayBackendFactory::create(&mut factory) {
        Ok(backend) => backend,
        Err(error) => panic!("create backend: {error:?}"),
    };
    let shared = factory.shared();
    let (_senders, specs) = create_inputs(
        true,
        vec![vec![DisplayInputOptions::TouchScreen(touch_options())]],
    )
    .unwrap();
    Fixture {
        backend,
        shared,
        specs,
    }
}

#[test]
fn two_live_frames_do_not_share_a_buffer() {
    let mut fixture = fixture();
    let backend = &mut fixture.backend;
    backend
        .configure_scanout(
            0,
            settings().width,
            settings().height,
            settings().width,
            settings().height,
            ResourceFormat::BlueGreenRedAlpha,
        )
        .unwrap();

    let first = backend.alloc_frame(0).unwrap();
    backend.frame_buffer(first).unwrap().fill(0x11);
    let second = backend.alloc_frame(0).unwrap();
    backend.frame_buffer(second).unwrap().fill(0x22);

    // Writing the second frame must not have disturbed the first.
    assert!(
        backend
            .frame_buffer(first)
            .unwrap()
            .iter()
            .all(|b| *b == 0x11)
    );
    assert!(
        backend
            .frame_buffer(second)
            .unwrap()
            .iter()
            .all(|b| *b == 0x22)
    );
}

#[test]
fn the_shared_frame_is_the_one_the_device_presented() {
    let mut fixture = fixture();
    let backend = &mut fixture.backend;
    backend
        .configure_scanout(
            0,
            settings().width,
            settings().height,
            settings().width,
            settings().height,
            ResourceFormat::BlueGreenRedAlpha,
        )
        .unwrap();
    assert!(fixture.shared.frame(0).is_none());

    paint(backend, 0, [0x10, 0x20, 0x30, 0xff]);

    let frame = fixture.shared.frame(0).expect("a presented frame");
    assert_eq!((frame.width, frame.height), (64, 48));
    // BGRA: blue comes first in memory.
    assert_eq!(&frame.pixels[..4], &[0x10, 0x20, 0x30, 0xff]);
    assert_eq!(fixture.shared.frames_total(), 1);
}

#[test]
fn wait_idle_needs_a_frame_newer_than_the_input() {
    let mut fixture = fixture();
    let backend = &mut fixture.backend;
    backend
        .configure_scanout(
            0,
            settings().width,
            settings().height,
            settings().width,
            settings().height,
            ResourceFormat::BlueGreenRedPad,
        )
        .unwrap();
    paint(backend, 0, [1, 2, 3, 0xff]);

    let since = fixture.shared.seq();
    // Nothing is drawing, so demanding a newer frame must time out.
    let idle = fixture.shared.wait_idle(
        since,
        true,
        Duration::from_millis(50),
        Duration::from_millis(250),
    );
    assert!(idle.timed_out, "settled without a new frame");
    assert_eq!(idle.seq, since);

    // Once a frame arrives it settles.
    paint(backend, 0, [4, 5, 6, 0xff]);
    let idle = fixture.shared.wait_idle(
        since,
        true,
        Duration::from_millis(50),
        Duration::from_millis(500),
    );
    assert!(!idle.timed_out);
    assert!(idle.seq > since);
}

#[test]
fn a_disabled_scanout_stops_serving_pixels() {
    let mut fixture = fixture();
    let backend = &mut fixture.backend;
    backend
        .configure_scanout(
            0,
            settings().width,
            settings().height,
            settings().width,
            settings().height,
            ResourceFormat::BlueGreenRedAlpha,
        )
        .unwrap();
    paint(backend, 0, [9, 9, 9, 0xff]);
    assert!(fixture.shared.frame(0).is_some());

    backend.disable_scanout(0).unwrap();
    assert!(fixture.shared.frame(0).is_none());
}

#[test]
fn the_socket_serves_the_presented_frame_and_rejects_stale_waits() {
    let mut fixture = fixture();
    let backend = &mut fixture.backend;
    backend
        .configure_scanout(
            0,
            settings().width,
            settings().height,
            settings().width,
            settings().height,
            ResourceFormat::BlueGreenRedAlpha,
        )
        .unwrap();
    paint(backend, 0, [0x30, 0x60, 0x90, 0xff]);

    let mut specs = std::mem::take(&mut fixture.specs);
    let senders: Vec<_> = specs.iter().map(|spec| spec.sender.clone()).collect();
    let touch = vec![Arc::new(std::sync::Mutex::new(TouchInjector::new(
        touch_options(),
    )))];
    let input_senders = vm_backend::InputSenders::from_senders(senders);
    let control = Arc::new(AgentControl::new(
        fixture.shared.clone(),
        input_senders,
        touch,
        true,
        false,
    ));

    let dir = std::env::temp_dir().join(format!("vm-agent-test-{}", std::process::id()));
    let path = dir.join("control.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let _guard = vm_agent::serve(path.clone(), control, shutdown).unwrap();

    let stream = UnixStream::connect(&path).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut request = |value: serde_json::Value| {
        writer.write_all(format!("{value}\n").as_bytes()).unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str::<serde_json::Value>(line.trim()).unwrap()
    };

    let hello = request(serde_json::json!({"cmd": "hello", "id": 1}));
    assert_eq!(hello["reply"], "hello");
    assert_eq!(hello["keyboard"], true);
    assert_eq!(hello["touchscreens"], 1);

    let state = request(serde_json::json!({"cmd": "state", "id": 2}));
    assert_eq!(state["reply"], "state");
    assert_eq!(
        (state["width"].as_u64(), state["height"].as_u64()),
        (Some(64), Some(48))
    );
    let first_hash = state["sha256"].as_str().unwrap().to_owned();
    assert_eq!(first_hash.len(), 64);

    // A screenshot of the same frame hashes the same as `state`.
    let shot = request(serde_json::json!({
        "cmd": "screenshot",
        "id": 3,
        "path": dir.join("shot.png").to_str().unwrap(),
    }));
    assert_eq!(shot["sha256"], first_hash);
    assert!(std::path::Path::new(shot["path"].as_str().unwrap()).exists());

    // A crop is a different image and reports its own size.
    let cropped = request(serde_json::json!({
        "cmd": "screenshot",
        "id": 4,
        "crop": {"x": 0, "y": 0, "width": 16, "height": 16},
    }));
    assert_eq!(
        (cropped["width"].as_u64(), cropped["height"].as_u64()),
        (Some(16), Some(16))
    );
    assert_ne!(cropped["sha256"], first_hash);

    // Before any input, `require_new` has nothing to wait for, so the settled
    // frame is returned immediately rather than timing out.
    let idle = request(serde_json::json!({
        "cmd": "wait_idle",
        "id": 5,
        "quiet_ms": 50,
        "max_ms": 250,
    }));
    assert_eq!(idle["timed_out"], false);
    assert_eq!(idle["sha256"], first_hash);

    // Touch must reach the device channel as multitouch events.
    let _begin = request(serde_json::json!({
        "cmd": "touch", "id": 6, "state": "begin", "x": 0.5, "y": 0.5,
    }));
    let events = drain(&mut specs[1]).expect("a touch event");
    assert!(events.iter().any(|event| event.value == 500), "{events:?}");

    // After input, a wait demanding a new frame must time out when the guest
    // never redraws. This is what stops an assertion accepting a stale screen.
    let stale = request(serde_json::json!({
        "cmd": "wait_idle",
        "id": 11,
        "quiet_ms": 50,
        "max_ms": 250,
    }));
    assert_eq!(stale["timed_out"], true);

    // Text must be rejected on a character the keyboard cannot type.
    let rejected = request(serde_json::json!({"cmd": "text", "id": 7, "text": "€"}));
    assert_eq!(rejected["reply"], "error");
    assert!(rejected["error"].as_str().unwrap().contains("cannot type"));

    // A resize changes what the host offers. The guest decides which offered
    // mode to scan out, so `width` keeps reporting the configured scanout and
    // only `offered_width` moves.
    let _resize = request(serde_json::json!({
        "cmd": "resize", "id": 8, "width": 800, "height": 600,
    }));
    let hello = request(serde_json::json!({"cmd": "hello", "id": 9}));
    assert_eq!(hello["displays"][0]["offered_width"], 800);
    assert_eq!(hello["displays"][0]["offered_height"], 600);
    assert_eq!(hello["displays"][0]["width"], 64);
    assert_eq!(hello["displays"][0]["height"], 48);

    // An unknown command is an error reply, not a dropped connection.
    let bad = request(serde_json::json!({"cmd": "nonsense", "id": 10}));
    assert_eq!(bad["reply"], "error");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Reads every event the control thread queued for one device.
fn drain(spec: &mut vm_backend::InputDeviceSpec) -> Option<Vec<vm_backend::InputEvent>> {
    use krun::InputEventsImpl;
    let mut events = Vec::new();
    while let Ok(Some(event)) = spec.port.next_event() {
        events.push(event);
    }
    (!events.is_empty()).then_some(events)
}

#[test]
fn touch_injector_maps_normalized_coordinates() {
    let mut injector = TouchInjector::new(touch_options());
    let events = injector.step(0, TouchState::Begin, (0.25, 0.75));
    // 0.25 of 0..1000 is 250; 0.75 is 750.
    assert!(events.iter().any(|event| event.value == 250));
    assert!(events.iter().any(|event| event.value == 750));
}
