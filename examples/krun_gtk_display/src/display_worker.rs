use super::scanout_paintable::ScanoutPaintable;
use crate::TouchBinding;
#[cfg(target_os = "linux")]
use crate::dmabuf::SharedDmabuf;
use crate::memory_format;
use gtk::{
    AlertDialog, Align, Application, ApplicationWindow, Button, DrawingArea, EventControllerKey,
    EventControllerLegacy, EventControllerMotion, HeaderBar, Overlay, Picture, Revealer,
    RevealerTransitionType, ToggleButton, Widget, Window,
    gdk::{self, EventSequence, EventType, MemoryFormat, TouchEvent},
    gio::ActionEntry,
    gio::Cancellable,
    glib::{
        self, Bytes, ControlFlow, IOCondition, Propagation, clone::Downgrade,
        timeout_add_local_once, unix_fd_add_local,
    },
    graphene::Point,
    prelude::*,
};
use krun::{InputEvent, InputEventType, Rect};
use log::{debug, trace, warn};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use utils::pollable_channel::{PollableChannelReciever, PollableChannelSender};
use vm_backend::{DisplayResize, FrameEvent, SYN_REPORT, TouchInjector, TouchState};

type EventSender = PollableChannelSender<InputEvent>;

/// Matches `VIRTIO_GPU_MAX_SCANOUTS`, the most scanouts a guest can ask for.
const MAX_DISPLAYS: usize = 16;

struct ScanoutWindow {
    window: ApplicationWindow,
    app_name: String,
    scanout_id: u32,
    width: i32,
    height: i32,
    format: MemoryFormat,
    scanout_paintable: ScanoutPaintable,
    /// Set right before our own teardown so closing does not prompt the user.
    tearing_down: Rc<std::cell::Cell<bool>>,
    /// The size the title currently names, so it is only rewritten on change.
    title_size: (i32, i32),
    /// Whether the guest currently has this scanout enabled.
    ///
    /// Informational only: the window stays mapped and keeps its last frame
    /// while the guest cycles the scanout, because the guest does that on every
    /// resize and remapping a window makes the compositor re-place it.
    enabled: bool,
    #[cfg(target_os = "linux")]
    current_dmabuf_id: Option<u32>,
    #[cfg(target_os = "linux")]
    last_displayed_dmabuf_id: Option<u32>,
}

impl ScanoutWindow {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        app: &Application,
        app_name: &str,
        scanout_id: u32,
        display_width: i32,
        display_height: i32,
        width: i32,
        height: i32,
        format: MemoryFormat,
        keyboard_event_tx: Option<EventSender>,
        touchscreens: Vec<TouchBinding>,
        on_resize: impl Fn(u32, u32) + 'static,
    ) -> Self {
        let header_bar = HeaderBar::new();
        let window = ApplicationWindow::builder()
            .application(app)
            .title(format!(
                "{app_name} - display {scanout_id} ({width}x{height})"
            ))
            .titlebar(&header_bar)
            .build();

        // Set just before our own teardown, so close() does not prompt the user.
        let tearing_down = Rc::new(std::cell::Cell::new(false));

        window.connect_close_request(glib::clone!(
            #[strong]
            tearing_down,
            move |window| {
                // Our own teardown closes the window; only a user close asks.
                if tearing_down.get() {
                    return Propagation::Proceed;
                }
                let dialog = AlertDialog::builder()
                .buttons(["Kill VM", "Only close the window", "Cancel"].as_ref())
                .default_button(0)
                .cancel_button(2)
                .modal(true)
                .message("Do you want kill the VM?")
                .detail("WARNING: Killing the VM may lead to loss of data or corruption of the VM image.\n\n\
                If you only close the window the VM will keep running and rendering the display in the background.")
                .build();
                dialog.choose(Some(window), None::<&Cancellable>, glib::clone!(
                    #[strong]
                    window,
                    move |b| match b {
                        Ok(0) => {
                            // SAFETY: Safe because we are terminating the process anyway.
                            // Currently, libkrun also uses _exit on normal VM exit, so we mimic
                            // that behavior here.
                            unsafe { libc::_exit(125) }
                        }
                        Ok(1) => {
                            window.set_visible(false);
                        },
                        Ok(2) => (),
                        Ok(_) => unreachable!("Unknown action"),
                        Err(e) => panic!("Failed to select option: {e}"),
                    }
                ));
                Propagation::Stop
            }
        ));

        window.add_action_entries([
            ActionEntry::builder("fullscreen")
                .activate(move |window: &ApplicationWindow, _, _| window.fullscreen())
                .build(),
            ActionEntry::builder("unfullscreen")
                .activate(move |window: &ApplicationWindow, _, _| window.unfullscreen())
                .build(),
        ]);

        let fullscreen_btn = Button::builder()
            .icon_name("view-fullscreen")
            .tooltip_text("Enter fullscreen mode")
            .action_name("win.fullscreen")
            .build();

        // Whether dragging the window edge re-modes the guest. Off lets the
        // window scale and letterbox whatever the guest scans out, which is what
        // you want when inspecting a mode rather than adopting it.
        let drive_guest = Rc::new(Cell::new(true));
        let resize_btn = ToggleButton::builder()
            .icon_name("zoom-fit-best-symbolic")
            .tooltip_text("Resize the guest to match this window")
            .active(true)
            .build();
        resize_btn.connect_toggled(glib::clone!(
            #[strong]
            drive_guest,
            move |button| drive_guest.set(button.is_active())
        ));

        let scanout_paintable = ScanoutPaintable::new(display_width, display_height);
        let picture = Picture::for_paintable(&scanout_paintable);
        window.set_titlebar(Some(&header_bar));
        // Both controls sit together at the end, so the title stays centred.
        header_bar.pack_end(&fullscreen_btn);
        header_bar.pack_end(&resize_btn);

        let overlay = build_overlay(window.as_ref());
        overlay.set_child(Some(&picture));
        // A non-interactive overlay tracks the content area without measuring
        // the titlebar or depending on the guest texture's dimensions.
        let resize_area = DrawingArea::builder().can_target(false).build();
        let last_size = Cell::new((display_width, display_height));
        let on_resize: Rc<dyn Fn(u32, u32)> = Rc::new(on_resize);
        let resize_window = window.clone();
        resize_area.connect_resize(glib::clone!(
            #[strong]
            drive_guest,
            #[strong]
            on_resize,
            move |_, width, height| {
                let window = &resize_window;
                if width <= 0 || height <= 0 {
                    return;
                }
                if last_size.replace((width, height)) == (width, height) {
                    return;
                }
                // With the toggle off, the window scales whatever the guest
                // scans out instead of re-moding it.
                if !drive_guest.get() {
                    return;
                }
                // The guest should scan out exactly the pixels the window can
                // show, or the picture gets resampled and looks soft. The
                // content area is logical, so scale it up to device pixels.
                let scale = window.scale_factor().max(1) as u32;
                on_resize(width as u32 * scale, height as u32 * scale);
            }
        ));
        overlay.add_overlay(&resize_area);
        window.set_child(Some(&overlay));

        window.present();

        if let Some(keyboard_event_tx) = keyboard_event_tx {
            picture.set_focusable(true);
            picture.grab_focus();
            attach_keyboard(keyboard_event_tx, &picture);
        }
        if !touchscreens.is_empty() {
            attach_touchscreens(&picture, &overlay, touchscreens);
        }

        Self {
            window,
            app_name: app_name.to_string(),
            scanout_id,
            width,
            height,
            format,
            scanout_paintable,
            tearing_down,
            title_size: (width, height),
            enabled: true,
            #[cfg(target_os = "linux")]
            current_dmabuf_id: None,
            #[cfg(target_os = "linux")]
            last_displayed_dmabuf_id: None,
        }
    }

    pub fn reconfigure(&mut self, width: i32, height: i32, format: gdk::MemoryFormat) {
        self.width = width;
        self.height = height;
        self.format = format;
    }

    /// Names the size of the frame actually on screen.
    ///
    /// Driven by arriving frames rather than by a configure or a resize request:
    /// a request is only an offer, and the guest may keep scanning out something
    /// else until it adopts the new mode. Naming the frame keeps the title
    /// truthful in between, including while fullscreen.
    ///
    /// Deferred: setting a title inside a frame update re-enters GTK's layout
    /// while the previous size is still being negotiated.
    fn update_title(&self, width: i32, height: i32) {
        let window = self.window.clone();
        let title = format!(
            "{name} - display {scanout} ({width}x{height})",
            name = self.app_name,
            scanout = self.scanout_id,
            width = width,
            height = height,
        );
        glib::idle_add_local_once(move || window.set_title(Some(&title)));
    }

    /// Records that the guest disabled or re-enabled the scanout.
    ///
    /// The window itself is left alone: the guest disables and re-creates a
    /// scanout on every resize, and unmapping the window makes the compositor
    /// re-place it, so it jumps to the middle of the screen. The last frame
    /// stays on screen until a new one arrives.
    fn set_enabled(&mut self, enabled: bool) {
        if self.enabled != enabled {
            debug!(
                "Scanout {}",
                if enabled { "re-enabled" } else { "disabled" }
            );
        }
        self.enabled = enabled;
    }

    /// Renders a frame, sizing the paintable from the frame itself.
    ///
    /// The cached geometry can lag a reconfigure, so the frame's own dimensions
    /// are authoritative: using the cached ones either drops the frame or draws
    /// it at the wrong scale.
    fn update_frame(&mut self, frame: &vm_backend::Frame) -> bool {
        let (width, height) = (frame.width as i32, frame.height as i32);
        // Compare against what the title last said, not against the cached
        // geometry: a ConfigureScanout can set the cache before a frame of that
        // size arrives, which would suppress the update.
        if self.title_size != (width, height) {
            self.title_size = (width, height);
            self.update_title(width, height);
        }
        self.reconfigure(width, height, memory_format(frame.format));
        let buffer = Bytes::from_owned(frame.pixels.to_vec());
        self.scanout_paintable
            .update(buffer, self.width, self.height, self.format, frame.damage)
    }

    #[cfg(target_os = "linux")]
    fn set_dmabuf(&self, dmabuf: SharedDmabuf, damage: Option<Rect>) -> bool {
        self.scanout_paintable
            .configure_dmabuf(dmabuf, None, damage)
    }
}

impl Drop for ScanoutWindow {
    fn drop(&mut self) {
        // close() runs the window's teardown; destroy() would bypass it.
        // The flag stops the close handler prompting the user.
        self.tearing_down.set(true);
        self.window.close();
    }
}

fn attach_keyboard(keyboard_tx: EventSender, widget: &impl IsA<Widget>) {
    let key_controller = EventControllerKey::new();

    let forwarder_press = keyboard_tx.clone();
    let pressed_keys = Rc::new(RefCell::new(HashSet::new()));
    let pressed_keys_clone = pressed_keys.clone();
    key_controller.connect_key_pressed(move |_controller, key, keycode, _modifiers| {
        let linux_keycode = gtk_keycode_to_linux(keycode);
        if linux_keycode == 0 {
            debug!("Unknown key GTK key={}, code={}", key, keycode);
            return Propagation::Proceed;
        }
        debug!(
            "Forwarding key press: GTK key={}, code={}, Linux code={}",
            key, keycode, linux_keycode
        );
        let is_first_keypress = pressed_keys_clone.borrow_mut().insert(linux_keycode);
        forwarder_press
            .send_many([
                InputEvent {
                    type_: InputEventType::Key as u16,
                    code: linux_keycode,
                    value: if is_first_keypress { 1 } else { 2 },
                },
                InputEvent {
                    type_: InputEventType::Syn as u16,
                    code: SYN_REPORT,
                    value: 0,
                },
            ])
            .unwrap();
        Propagation::Proceed
    });

    let forwarder_release = keyboard_tx;
    key_controller.connect_key_released(move |_controller, key, keycode, _modifiers| {
        let linux_keycode = gtk_keycode_to_linux(keycode);
        debug!(
            "Forwarding key release: GTK key={}, code={}, Linux code={}",
            key, keycode, linux_keycode
        );
        pressed_keys.borrow_mut().remove(&linux_keycode);
        forwarder_release
            .send_many([
                InputEvent {
                    type_: InputEventType::Key as u16,
                    code: linux_keycode,
                    value: 0,
                },
                InputEvent {
                    type_: InputEventType::Syn as u16,
                    code: SYN_REPORT,
                    value: 0,
                },
            ])
            .unwrap();
    });

    widget.add_controller(key_controller);
}

/// Maps a GTK key code to a Linux input key code, or 0 when unsupported.
///
/// GTK key codes are the Linux codes offset by 8.
fn gtk_keycode_to_linux(gtk_key: u32) -> u16 {
    const GTK_KEY_OFFSET: u32 = 8;
    if gtk_key < GTK_KEY_OFFSET {
        return 0;
    }
    let linux_key = (gtk_key - GTK_KEY_OFFSET) as u16;
    if vm_backend::SUPPORTED_KEYBOARD_KEYS.contains(&linux_key) {
        linux_key
    } else {
        0
    }
}

/// Maps a point (px, py in window coordinates) to the coordinates of a paintable inside a picture
/// The returned coordinates are normalized where (0..1) corresponds to coords within the paintable
fn compute_point_inside_paintable(
    picture: &Picture,
    container: &Overlay,
    (x, y): (f64, f64), // window coords
) -> Option<(f64, f64)> {
    let paintable = picture.paintable()?;

    let native = container.native().unwrap();
    let (x_offset, y_offset) = native.surface_transform();
    let p = native.compute_point(
        picture,
        &Point::new((x - x_offset) as f32, (y - y_offset) as f32),
    )?;
    let point_x = p.x() as f64;
    let point_y = p.y() as f64;

    let img_w = picture.width() as f64;
    let img_h = picture.height() as f64;
    let paintable_w = paintable.intrinsic_width() as f64;
    let paintable_h = paintable.intrinsic_height() as f64;

    let x_scale = img_w / paintable_w;
    let y_scale = img_h / paintable_h;
    let scale = f64::min(x_scale, y_scale);

    // Size of the empty area besides the paintable in the image (both left+right together)
    let x_space = img_w - paintable_w * scale;
    // Size of the empty area besides the paintable in the image (both top+bottom together)
    let y_space = img_h - paintable_h * scale;

    let x_rel = (point_x - x_space / 2.0) / (img_w - x_space);
    let y_rel = (point_y - y_space / 2.0) / (img_h - y_space);

    Some((x_rel.clamp(0.0, 1.0), y_rel.clamp(0.0, 1.0)))
}

/// Attaches one controller per touchscreen to the picture.
///
/// The injector is shared with the agent socket, so a window click and a socket
/// click take the identical path: this function only names the finger and the
/// state, then hands the events to the same injector the socket uses.
fn attach_touchscreens(picture: &Picture, overlay: &Overlay, touchscreens: Vec<TouchBinding>) {
    struct Controller {
        sender: EventSender,
        injector: Arc<Mutex<TouchInjector>>,
        /// GTK touch sequences in arrival order, mapped to finger slots.
        fingers: RefCell<HashMap<EventSequence, u16>>,
        next_finger: Cell<u16>,
        pressed: Cell<bool>,
    }

    impl Controller {
        fn emit(&self, events: Vec<InputEvent>) {
            if !events.is_empty() {
                let _ = self.sender.send_many(events);
            }
        }
    }

    let picture_weak = Downgrade::downgrade(picture);
    let overlay_weak = Downgrade::downgrade(overlay);

    for binding in touchscreens {
        let controller = Rc::new(Controller {
            sender: binding.sender,
            injector: binding.injector,
            fingers: RefCell::new(HashMap::new()),
            next_finger: Cell::new(0),
            pressed: Cell::new(false),
        });
        let pressed_by_mouse = controller
            .injector
            .lock()
            .unwrap()
            .options()
            .triggered_by_mouse;

        let input_controller = EventControllerLegacy::new();
        let picture_weak = picture_weak.clone();
        let overlay_weak = overlay_weak.clone();

        input_controller.connect_event(move |_, event| {
            let picture = picture_weak.upgrade().unwrap();
            let overlay = overlay_weak.upgrade().unwrap();

            let (position, state, seq) = if let Some(event) = event.downcast_ref::<TouchEvent>() {
                let state = match event.event_type() {
                    EventType::TouchBegin => TouchState::Begin,
                    EventType::TouchUpdate => TouchState::Update,
                    EventType::TouchEnd | EventType::TouchCancel => TouchState::End,
                    _ => return Propagation::Proceed,
                };
                (
                    event.position().unwrap(),
                    state,
                    Some(event.event_sequence()),
                )
            } else if let Some(event) = event.downcast_ref::<gdk::ButtonEvent>()
                && pressed_by_mouse
                // A button press does not carry BUTTON1_MASK for the button it
                // is pressing, so the modifier state cannot select the button.
                && event.button() == gdk::BUTTON_PRIMARY
            {
                let state = match event.event_type() {
                    EventType::ButtonPress => TouchState::Begin,
                    EventType::ButtonRelease => TouchState::End,
                    _ => return Propagation::Proceed,
                };
                controller.pressed.set(state == TouchState::Begin);
                (event.position().unwrap(), state, None)
            } else if let Some(event) = event.downcast_ref::<gdk::MotionEvent>()
                && pressed_by_mouse
                && controller.pressed.get()
            {
                (event.position().unwrap(), TouchState::Update, None)
            } else {
                return Propagation::Proceed;
            };

            let Some(position) = compute_point_inside_paintable(&picture, &overlay, position)
            else {
                return Propagation::Proceed;
            };

            let finger = match seq {
                Some(seq) => {
                    let mut fingers = controller.fingers.borrow_mut();
                    if state == TouchState::End {
                        fingers.remove(&seq).unwrap_or(0)
                    } else {
                        let next = controller.next_finger.get();
                        *fingers.entry(seq).or_insert_with(|| {
                            controller.next_finger.set(next.wrapping_add(1));
                            next
                        })
                    }
                }
                None => {
                    if state == TouchState::End {
                        controller.next_finger.set(0);
                    }
                    0
                }
            };

            let (events, deferred) = {
                let mut injector = controller.injector.lock().unwrap();
                let events = injector.step(finger, state, position);
                let deferred = injector.wants_flush();
                (events, deferred)
            };
            controller.emit(events);

            // Motion arrives faster than the guest can use it, so one flush per
            // GTK frame instead of one SYN per motion event.
            if deferred {
                let sender = controller.sender.clone();
                let injector = controller.injector.clone();
                timeout_add_local_once(Duration::from_millis(4), move || {
                    let events = injector.lock().unwrap().flush();
                    if !events.is_empty() {
                        let _ = sender.send_many(events);
                    }
                });
            }

            Propagation::Stop
        });
        overlay.add_controller(input_controller);
    }
}

fn build_overlay(window: &Window) -> Overlay {
    let overlay_bar = HeaderBar::builder()
        .valign(Align::Start)
        .hexpand_set(false)
        .hexpand(false)
        .opacity(0.8)
        .build();

    let overlay = Overlay::new();
    let revealer = Revealer::builder()
        .transition_type(RevealerTransitionType::SwingDown)
        .transition_duration(300)
        .reveal_child(false)
        .build();
    revealer.set_child(Some(&overlay_bar));
    overlay.add_overlay(&revealer);

    let overlay_unfullscreen_btn = Button::builder()
        .tooltip_text("Exit fullscreen mode")
        .icon_name("view-restore")
        .action_name("win.unfullscreen")
        .build();

    let bar_controller = EventControllerMotion::new();
    bar_controller.connect_leave(glib::clone!(
        #[weak]
        revealer,
        move |_| {
            revealer.set_reveal_child(false);
        }
    ));
    overlay_bar.add_controller(bar_controller);

    let overlay_controller = EventControllerMotion::new();
    overlay_controller.connect_motion(glib::clone!(
        #[weak]
        revealer,
        #[weak]
        window,
        move |_motion, _x, y| {
            if window.is_fullscreen() && y < 1.0 {
                revealer.set_reveal_child(true);
            }
        }
    ));
    overlay.add_controller(overlay_controller);

    overlay_bar.pack_end(&overlay_unfullscreen_btn);
    overlay_bar.set_show_title_buttons(false);

    overlay
}

pub struct DisplayWorker {
    app: Application,
    app_name: String,
    rx: PollableChannelReciever<FrameEvent>,
    resize: Arc<DisplayResize>,
    keyboard_event_tx: Option<EventSender>,
    touchscreens: Vec<Vec<TouchBinding>>,
    scanouts: RefCell<[Option<ScanoutWindow>; MAX_DISPLAYS]>,
    #[cfg(target_os = "linux")]
    imported_dmabufs: RefCell<HashMap<u32, SharedDmabuf>>,
}

impl DisplayWorker {
    pub fn new(
        app: Application,
        app_name: String,
        rx: PollableChannelReciever<FrameEvent>,
        resize: Arc<DisplayResize>,
        keyboard_event_tx: Option<EventSender>,
        touchscreens: Vec<Vec<TouchBinding>>,
    ) -> Self {
        Self {
            app,
            app_name,
            rx,
            resize,
            keyboard_event_tx,
            touchscreens,
            scanouts: Default::default(),
            #[cfg(target_os = "linux")]
            imported_dmabufs: RefCell::new(HashMap::new()),
        }
    }

    fn create_scanout(
        &self,
        scanout_id: u32,
        (display_width, display_height): (u32, u32),
        (width, height): (u32, u32),
        format: MemoryFormat,
    ) -> ScanoutWindow {
        let resize = self.resize.clone();
        ScanoutWindow::new(
            &self.app,
            &self.app_name,
            scanout_id,
            display_width as i32,
            display_height as i32,
            width as i32,
            height as i32,
            format,
            self.keyboard_event_tx.clone(),
            self.touchscreens
                .get(scanout_id as usize)
                .cloned()
                .unwrap_or_default(),
            move |width, height| {
                if let Err(error) = resize.set_size(scanout_id, width, height) {
                    warn!("Failed to notify scanout {scanout_id} resize: {error}");
                }
            },
        )
    }

    fn handle_event(&self) {
        let mut scanouts = self.scanouts.borrow_mut();
        while let Some(msg) = self.rx.try_recv().unwrap() {
            match msg {
                FrameEvent::ConfigureScanout {
                    scanout_id,
                    display_width,
                    display_height,
                    width,
                    height,
                    format,
                } => {
                    if let Some(ref mut scanout) = scanouts[scanout_id as usize] {
                        trace!(
                            "Update params of scanout {scanout_id}: width={width} height={height} format={format:?}"
                        );
                        scanout.reconfigure(width as i32, height as i32, memory_format(format));
                        scanout.set_enabled(true);
                    } else {
                        debug!(
                            "Enable scanout {scanout_id} width={width} height={height} format={format:?}"
                        );
                        scanouts[scanout_id as usize] = Some(self.create_scanout(
                            scanout_id,
                            (display_width, display_height),
                            (width, height),
                            memory_format(format),
                        ));
                    }
                }
                FrameEvent::DisableScanout { scanout_id } => {
                    debug!("Disable scanout {scanout_id}");
                    // Keep the window so re-enabling the scanout reuses it.
                    if let Some(scanout) = &mut scanouts[scanout_id as usize] {
                        scanout.set_enabled(false);
                    }
                }
                FrameEvent::UpdateScanout(frame) => {
                    if let Some(scanout) = &mut scanouts[frame.scanout_id as usize] {
                        trace!("Update scanout {}", frame.scanout_id);
                        scanout.update_frame(&frame);
                    } else {
                        warn!(
                            "Attempted to update non-existent scanout: {}",
                            frame.scanout_id
                        );
                    }
                }
                #[cfg(target_os = "linux")]
                FrameEvent::ImportDmabuf {
                    dmabuf_id,
                    dmabuf_export,
                } => match SharedDmabuf::new(dmabuf_export) {
                    Ok(dmabuf) => {
                        self.imported_dmabufs.borrow_mut().insert(dmabuf_id, dmabuf);
                    }
                    Err(error) => {
                        warn!("Rejecting dmabuf {dmabuf_id}: {error}");
                        // The producer believes the backend took the descriptors,
                        // but a rejected import closes them instead.
                        for plane in crate::dmabuf::planes(&dmabuf_export) {
                            // SAFETY: the export is not imported, so nothing else
                            // closes these descriptors.
                            unsafe { libc::close(plane.fd) };
                        }
                    }
                },
                #[cfg(target_os = "linux")]
                FrameEvent::UnrefDmabuf { dmabuf_id } => {
                    self.imported_dmabufs.borrow_mut().remove(&dmabuf_id);
                }
                #[cfg(target_os = "linux")]
                FrameEvent::ConfigureScanoutDmabuf {
                    scanout_id,
                    display_width,
                    display_height,
                    dmabuf_id,
                } => {
                    let dmabuf = self.imported_dmabufs.borrow().get(&dmabuf_id).cloned();
                    match dmabuf {
                        Some(dmabuf) => {
                            if scanouts[scanout_id as usize].is_none() {
                                scanouts[scanout_id as usize] = Some(self.create_scanout(
                                    scanout_id,
                                    (display_width, display_height),
                                    (dmabuf.width, dmabuf.height),
                                    // A dmabuf scanout never uses the CPU format.
                                    MemoryFormat::B8g8r8a8,
                                ));
                            }
                            if let Some(scanout) = &mut scanouts[scanout_id as usize] {
                                scanout.current_dmabuf_id = Some(dmabuf_id);
                            }
                        }
                        None => warn!(
                            "Attempted to configure scanout {scanout_id} with unknown dmabuf {dmabuf_id}"
                        ),
                    }
                }
                #[cfg(target_os = "linux")]
                FrameEvent::UpdateScanoutDmabuf {
                    scanout_id,
                    damage,
                    response,
                } => {
                    let success = match &mut scanouts[scanout_id as usize] {
                        Some(scanout) => match scanout
                            .current_dmabuf_id
                            .and_then(|id| self.imported_dmabufs.borrow().get(&id).cloned())
                        {
                            Some(dmabuf) => {
                                let success = scanout.set_dmabuf(dmabuf, damage);
                                if success {
                                    if let Some(previous) = scanout.last_displayed_dmabuf_id
                                        && Some(previous) != scanout.current_dmabuf_id
                                    {
                                        self.imported_dmabufs.borrow_mut().remove(&previous);
                                    }
                                    scanout.last_displayed_dmabuf_id = scanout.current_dmabuf_id;
                                }
                                success
                            }
                            None => {
                                warn!("Update of scanout {scanout_id} without a dmabuf");
                                false
                            }
                        },
                        None => {
                            warn!("Update of non-existent dmabuf scanout {scanout_id}");
                            false
                        }
                    };
                    if response.send(success).is_err() {
                        warn!("The device stopped waiting for a dmabuf update");
                    }
                }
            }
        }
    }

    /// Runs a GTK application in the current thread, rendering the frame events
    /// sent over the channel.
    pub fn run(
        app_name: String,
        rx: PollableChannelReciever<FrameEvent>,
        resize: Arc<DisplayResize>,
        keyboard_tx: Option<EventSender>,
        touchscreens: Vec<Vec<TouchBinding>>,
        read_only: bool,
    ) {
        let app = Application::builder().build();

        // Hold the application so it doesn't close when we don't have any windows open. We hold the
        // app forever, because currently libkrun just exits the process on VM shutdown so there is
        // no way for us to do anything better here for now.
        let _app_hold = app.hold();
        let rx_fd = rx.as_raw_fd();

        let (keyboard_tx, touchscreens) = if read_only {
            (None, Vec::new())
        } else {
            (keyboard_tx, touchscreens)
        };

        let display_worker = Rc::new(DisplayWorker::new(
            app.clone(),
            app_name,
            rx,
            resize,
            keyboard_tx,
            touchscreens,
        ));
        app.connect_activate(move |_app| {
            let display_worker = display_worker.clone();
            unix_fd_add_local(rx_fd, IOCondition::IN, move |_, _| {
                display_worker.handle_event();
                ControlFlow::Continue
            });
        });
        app.run_with_args::<&str>(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Instant;
    use utils::pollable_channel::pollable_channel;

    thread_local! {
        /// GTK exports a `GApplication` once per process. `Application` is not
        /// `Sync`, and GTK tests run on one thread anyway, so each test thread
        /// builds and registers exactly one.
        static TEST_APP: Application = {
            let app = Application::builder().build();
            app.register(None::<&Cancellable>)
                .expect("register the test application");
            app
        };
    }

    fn test_app() -> Application {
        TEST_APP.with(Clone::clone)
    }

    #[test]
    #[ignore = "requires a GTK display"]
    fn window_resize_reports_the_content_area() {
        gtk::test_synced(|| {
            let app = test_app().clone();
            let (_tx, rx) = pollable_channel().unwrap();
            let resize = Arc::new(DisplayResize::new().unwrap());
            let worker =
                DisplayWorker::new(app, "Resize test".into(), rx, resize.clone(), None, vec![]);
            let scanout = worker.create_scanout(1, (640, 480), (640, 480), MemoryFormat::B8g8r8a8);
            let content = scanout.window.child().unwrap();
            let context = glib::MainContext::default();

            let wait_for = |what: &str, ready: &dyn Fn() -> bool| {
                let start = Instant::now();
                while !ready() {
                    assert!(
                        start.elapsed() < Duration::from_secs(3),
                        "timed out waiting for {what}: content {}x{}, reported {:?}",
                        content.width(),
                        content.height(),
                        resize.size(1),
                    );
                    if !context.iteration(false) {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            };

            wait_for("the first layout", &|| content.width() > 0);

            // Whatever the window settles on must be reported as the content
            // area, not as the window size including decorations.
            wait_for("a reported size", &|| resize.size(1).is_some());
            let (width, height) = resize.size(1).expect("a reported size");
            assert_eq!(
                (width as i32, height as i32),
                (content.width(), content.height()),
                "the reported size is the drawable content area"
            );

            // Only the scanout that resized is affected.
            assert_eq!(resize.size(0), None);
        });
    }

    #[test]
    #[ignore = "requires a GTK display"]
    fn a_disabled_scanout_keeps_its_window() {
        gtk::test_synced(|| {
            let app = test_app().clone();
            let (tx, rx) = pollable_channel().unwrap();
            let resize = Arc::new(DisplayResize::new().unwrap());
            let worker =
                DisplayWorker::new(app, "Scanout lifecycle".into(), rx, resize, None, vec![]);

            let configure = |width: u32, height: u32| FrameEvent::ConfigureScanout {
                scanout_id: 0,
                display_width: width,
                display_height: height,
                width,
                height,
                format: krun::ResourceFormat::BlueGreenRedAlpha,
            };

            tx.send(configure(640, 480)).unwrap();
            worker.handle_event();
            let first = worker.scanouts.borrow()[0]
                .as_ref()
                .map(|s| s.window.clone());
            let first = first.expect("a window after the first configure");

            // A resize makes the guest disable and re-create the scanout. The
            // window must stay mapped throughout: unmapping it makes the
            // compositor re-place it, and destroying it would flash.
            tx.send(FrameEvent::DisableScanout { scanout_id: 0 })
                .unwrap();
            worker.handle_event();
            {
                let scanouts = worker.scanouts.borrow();
                let scanout = scanouts[0].as_ref().expect("the window survives a disable");
                assert!(!scanout.enabled, "the scanout is recorded as disabled");
                assert!(
                    scanout.window.is_visible(),
                    "a disabled scanout keeps its window mapped"
                );
            }

            tx.send(configure(800, 600)).unwrap();
            worker.handle_event();
            {
                let scanouts = worker.scanouts.borrow();
                let scanout = scanouts[0]
                    .as_ref()
                    .expect("the window survives a reconfigure");
                assert!(scanout.enabled, "the scanout is recorded as enabled");
                assert!(
                    scanout.window == first,
                    "the same window is reused, not recreated"
                );
                assert!(scanout.window.is_visible(), "the window is still mapped");
                assert_eq!((scanout.width, scanout.height), (800, 600));
            }
        });
    }

    #[test]
    fn maps_gtk_keycodes_by_the_eight_code_offset() {
        // KEY_A is 30, so GTK reports 38 for the same physical key.
        assert_eq!(gtk_keycode_to_linux(30 + 8), 30);
        assert_eq!(gtk_keycode_to_linux(4), 0);
        // A key outside the advertised set maps to nothing, not to a guess.
        assert_eq!(gtk_keycode_to_linux(0xffff), 0);
    }
}
