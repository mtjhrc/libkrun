//! The control socket: accepts one client at a time, executes commands against
//! the framebuffer and the input devices, and answers in the protocol's JSON.

use crate::image::{Image, crop, to_rgba};
use crate::protocol::{
    DamageReply, DisplayReply, IdleReply, PROTOCOL_VERSION, Reply, Request, Response,
    ScreenshotReply, StateReply,
};
use anyhow::{Context, bail};
use log::{debug, warn};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use vm_backend::{
    Frame, FrameSource, InputEvent, InputSenders, SharedState, TouchInjector, TouchState,
    key_events, text_events,
};

/// What the socket needs to serve commands.
pub struct AgentControl {
    shared: Arc<SharedState>,
    inputs: InputSenders,
    /// One injector per touchscreen, in device order.
    touch: Mutex<Vec<Arc<Mutex<TouchInjector>>>>,
    keyboard: bool,
    gui: bool,
    /// The frame sequence at the moment of the last command that changed what
    /// the guest sees. `wait_idle` with `require_new` demands a frame newer than
    /// this, so a click cannot be satisfied by a frame that predates it.
    last_mutation: Mutex<u64>,
}

impl AgentControl {
    pub fn new(
        shared: Arc<SharedState>,
        inputs: InputSenders,
        touch: Vec<Arc<Mutex<TouchInjector>>>,
        keyboard: bool,
        gui: bool,
    ) -> Self {
        Self {
            shared,
            inputs,
            touch: Mutex::new(touch),
            keyboard,
            gui,
            last_mutation: Mutex::new(0),
        }
    }

    /// The device index of the keyboard, when the VM has one.
    fn keyboard_index(&self) -> Option<usize> {
        self.keyboard.then_some(0)
    }

    /// The injector driving `scanout`'s touchscreen.
    ///
    /// Touchscreens are created in display order, so a scanout with no
    /// touchscreen of its own falls back to the last one.
    fn touch_injector(&self, scanout: u32) -> Option<Arc<Mutex<TouchInjector>>> {
        let touch = self.touch.lock().unwrap();
        let index = (scanout as usize).min(touch.len().checked_sub(1)?);
        touch.get(index).cloned()
    }

    /// The key events for a command that changes the guest's screen, recorded so
    /// the following `wait_idle` cannot be satisfied by a stale frame.
    fn record_mutation(&self) {
        let seq = self.shared.seq();
        let mut last_mutation = self.last_mutation.lock().unwrap();
        *last_mutation = last_mutation.max(seq);
    }

    fn frame(&self, scanout: u32) -> anyhow::Result<(Arc<Frame>, Image)> {
        let frame = self.shared.frame(scanout).with_context(|| {
            match self.shared.source(scanout) {
                FrameSource::Dmabuf { .. } => format!(
                    "scanout {scanout} is showing a dmabuf, whose pixels only the window can read"
                ),
                _ => format!("scanout {scanout} has not drawn a frame yet"),
            }
        })?;
        let image = Image::new(
            frame.width,
            frame.height,
            to_rgba(frame.format, &frame.pixels),
        )?;
        Ok((frame, image))
    }

    fn displays(&self) -> Vec<DisplayReply> {
        self.shared
            .displays()
            .iter()
            .enumerate()
            .map(|(index, display)| {
                let (offered_width, offered_height) = self
                    .shared
                    .resize()
                    .size(index)
                    .unwrap_or((display.width, display.height));
                let geometry = self.shared.scanout(index as u32);
                DisplayReply {
                    scanout: index as u32,
                    width: geometry.map_or(0, |scanout| scanout.display_width),
                    height: geometry.map_or(0, |scanout| scanout.display_height),
                    offered_width,
                    offered_height,
                    connected: geometry.is_some()
                        && geometry.is_some_and(|scanout| {
                            scanout.display_width != 0 && scanout.display_height != 0
                        }),
                }
            })
            .collect()
    }

    fn pressed(&self, scanout: u32) -> bool {
        self.touch_injector(scanout)
            .is_some_and(|injector| injector.lock().unwrap().is_pressed())
    }

    pub fn state(&self, scanout: u32) -> anyhow::Result<StateReply> {
        let (_, image) = self.frame(scanout)?;
        Ok(StateReply {
            scanout,
            width: image.width,
            height: image.height,
            sha256: image.sha256(),
            frames: self.shared.frames_total(),
            uniform: image.is_uniform(),
            pressed: self.pressed(scanout),
        })
    }

    pub fn wait_idle(
        &self,
        scanout: u32,
        quiet: Duration,
        max: Duration,
        require_new: bool,
    ) -> anyhow::Result<IdleReply> {
        let since = *self.last_mutation.lock().unwrap();
        let idle = self.shared.wait_idle(since, require_new, quiet, max);
        let sha256 = match self.shared.source(scanout) {
            FrameSource::Pixels(frame) => Image::new(
                frame.width,
                frame.height,
                to_rgba(frame.format, &frame.pixels),
            )?
            .sha256(),
            FrameSource::Empty | FrameSource::Dmabuf { .. } => String::new(),
        };
        Ok(IdleReply {
            frames: idle.frames,
            seq: idle.seq,
            sha256,
            timed_out: idle.timed_out,
            damage: idle.damage.0.map(|rect| DamageReply {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
            }),
        })
    }

    pub fn screenshot(
        &self,
        scanout: u32,
        path: Option<&str>,
        crop_rect: Option<(u32, u32, u32, u32)>,
    ) -> anyhow::Result<ScreenshotReply> {
        let (_, image) = self.frame(scanout)?;
        let image = match crop_rect {
            Some((x, y, width, height)) => crop(&image, x, y, width, height)?,
            None => image,
        };
        let sha256 = image.sha256();
        let (path, base64) = match path {
            Some(path) => {
                write_png(Path::new(path), &image)?;
                (Some(path.to_owned()), None)
            }
            None => {
                if image.pixels.len() <= INLINE_LIMIT_BYTES {
                    (None, Some(base64(&image.png()?)))
                } else {
                    bail!(
                        "a {}x{} capture is too large to inline; pass a path",
                        image.width,
                        image.height
                    );
                }
            }
        };
        Ok(ScreenshotReply {
            width: image.width,
            height: image.height,
            sha256,
            path,
            base64,
        })
    }

    pub fn touch(
        &self,
        scanout: u32,
        state: TouchState,
        position: (f64, f64),
        finger: u16,
    ) -> anyhow::Result<bool> {
        let injector = self
            .touch_injector(scanout)
            .with_context(|| format!("scanout {scanout} has no touchscreen"))?;
        let keyboard = self.keyboard as usize;
        let device =
            keyboard + (scanout as usize).min(self.touch.lock().unwrap().len().saturating_sub(1));
        let Some(sender) = self.inputs.get(device) else {
            bail!("touchscreen {scanout} has no input channel");
        };
        let mut injector = injector.lock().unwrap();
        let events = injector.step(finger, state, position);
        if !events.is_empty() {
            sender.send_many(events).context("send touch events")?;
        }
        drop(injector);
        self.record_mutation();
        Ok(self.pressed(scanout))
    }

    pub fn text(&self, text: &str) -> anyhow::Result<usize> {
        let keyboard = self
            .keyboard_index()
            .with_context(|| "this VM has no keyboard")?;
        let sender = self
            .inputs
            .get(keyboard)
            .with_context(|| "keyboard has no input channel")?;
        let events = text_events(text).map_err(|character| {
            anyhow::anyhow!("the virtual keyboard cannot type {character:?} (US layout only)")
        })?;
        sender.send_many(events).context("send text events")?;
        self.record_mutation();
        Ok(text.chars().count())
    }

    pub fn keys(&self, codes: &[u16]) -> anyhow::Result<usize> {
        let keyboard = self
            .keyboard_index()
            .with_context(|| "this VM has no keyboard")?;
        let sender = self
            .inputs
            .get(keyboard)
            .with_context(|| "keyboard has no input channel")?;
        let events: Vec<InputEvent> = codes.iter().flat_map(|code| key_events(*code)).collect();
        sender.send_many(events).context("send key events")?;
        self.record_mutation();
        Ok(codes.len())
    }

    /// Offers a new size. Whether the guest adopts it is up to the guest's
    /// compositor, so a caller must re-read `state` rather than assume it.
    pub fn resize(&self, scanout: u32, width: u32, height: u32) -> anyhow::Result<()> {
        self.shared
            .resize()
            .set_size(scanout, width, height)
            .context("request a display size")?;
        self.record_mutation();
        Ok(())
    }

    fn hello(&self) -> Reply {
        Reply::Hello {
            version: PROTOCOL_VERSION,
            displays: self.displays(),
            keyboard: self.keyboard,
            touchscreens: self.touch.lock().unwrap().len(),
            gui: self.gui,
        }
    }

    fn execute(&self, request: Request) -> Reply {
        let result = match request {
            Request::Hello => Ok(self.hello()),
            Request::State { scanout } => self.state(scanout).map(Reply::State),
            Request::WaitIdle {
                scanout,
                quiet_ms,
                max_ms,
                require_new,
            } => self
                .wait_idle(
                    scanout,
                    Duration::from_millis(quiet_ms),
                    Duration::from_millis(max_ms),
                    require_new,
                )
                .map(Reply::WaitIdle),
            Request::Screenshot {
                scanout,
                path,
                crop,
            } => self
                .screenshot(
                    scanout,
                    path.as_deref(),
                    crop.map(|rect| (rect.x, rect.y, rect.width, rect.height)),
                )
                .map(Reply::Screenshot),
            Request::Touch {
                scanout,
                state,
                x,
                y,
                finger,
            } => self
                .touch(scanout, state.to_state(), (x, y), finger)
                .map(|pressed| Reply::Touch { pressed }),
            Request::Text { text } => self
                .text(&text)
                .map(|characters| Reply::Text { characters }),
            Request::Keys { codes } => self.keys(&codes).map(|count| Reply::Keys { codes: count }),
            Request::Resize {
                scanout,
                width,
                height,
            } => self
                .resize(scanout, width, height)
                .map(|()| Reply::Resize { width, height }),
        };
        match result {
            Ok(reply) => reply,
            Err(error) => Reply::error(error),
        }
    }
}

/// Captures larger than this must be written to a file.
const INLINE_LIMIT_BYTES: usize = 4 << 20;

fn write_png(path: &Path, image: &Image) -> anyhow::Result<()> {
    let png = image.png()?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).context("create the screenshot directory")?;
    }
    std::fs::write(path, png).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        encoded.push(ALPHABET[(n >> 18) as usize & 63] as char);
        encoded.push(ALPHABET[(n >> 12) as usize & 63] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    encoded
}

/// A line as it arrives, before it is parsed.
#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    id: Option<u64>,
}

/// Serves `control` on `path` until the process exits.
///
/// The socket is created with the caller's permissions and removed on drop of
/// the returned guard, so a crashed run does not leave a stale socket.
pub fn serve(
    path: PathBuf,
    control: Arc<AgentControl>,
    shutdown: Arc<AtomicBool>,
) -> anyhow::Result<SocketGuard> {
    let _ = std::fs::remove_file(&path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).context("create the socket directory")?;
    }
    let listener = UnixListener::bind(&path).context("bind the control socket")?;
    listener
        .set_nonblocking(true)
        .context("make the control socket nonblocking")?;
    log::info!("agent control socket: {}", path.display());

    let guard = SocketGuard { path: path.clone() };
    thread::Builder::new()
        .name("agent control".into())
        .spawn(move || {
            while !shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let control = control.clone();
                        if let Err(error) = serve_client(stream, control) {
                            warn!("agent client disconnected: {error}");
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => warn!("agent accept failed: {error}"),
                }
            }
        })
        .context("spawn the control socket thread")?;
    Ok(guard)
}

fn serve_client(stream: UnixStream, control: Arc<AgentControl>) -> anyhow::Result<()> {
    stream
        .set_nonblocking(false)
        .context("blocking control stream")?;
    let mut writer = stream.try_clone().context("clone the control stream")?;
    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let line = line.context("read a command")?;
        if line.trim().is_empty() {
            continue;
        }
        let id = serde_json::from_str::<Line>(&line)
            .ok()
            .and_then(|line| line.id);
        let reply = match serde_json::from_str::<Request>(&line) {
            Ok(request) => {
                debug!("agent command: {line}");
                control.execute(request)
            }
            Err(error) => Reply::error(format!("bad command: {error}")),
        };
        let response = Response { id, reply };
        let mut encoded = serde_json::to_string(&response).context("encode a response")?;
        encoded.push('\n');
        writer
            .write_all(encoded.as_bytes())
            .context("write a response")?;
    }
    Ok(())
}

/// Removes the socket file when the process exits normally.
pub struct SocketGuard {
    path: PathBuf,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The protocol description for `--print-socket-protocol`, so an agent skill
/// can always match the running binary instead of a doc that goes stale.
pub fn socket_protocol() -> String {
    let mut out = String::new();
    out.push_str("vm agent control protocol v");
    out.push_str(&PROTOCOL_VERSION.to_string());
    out.push_str("\n\nOne JSON object per line over a Unix socket. Every command echoes `id` when given.\n\nCommands:\n");
    for line in [
        r#"  {"cmd":"hello"} -> version, displays, keyboard, touchscreens, gui"#,
        r#"  {"cmd":"state","scanout":0} -> width, height, sha256, frames, uniform, pressed"#,
        r#"  {"cmd":"wait_idle","scanout":0,"quiet_ms":150,"max_ms":5000,"require_new":true} -> sha256, seq, timed_out, damage"#,
        r#"  {"cmd":"screenshot","scanout":0,"path":"/tmp/shot.png","crop":{"x":0,"y":0,"width":100,"height":100}}"#,
        r#"  {"cmd":"touch","scanout":0,"state":"begin","x":0.5,"y":0.5,"finger":0}"#,
        r#"  {"cmd":"text","text":"hello"}"#,
        r#"  {"cmd":"keys","codes":[28]}"#,
        r#"  {"cmd":"resize","scanout":0,"width":1024,"height":768}"#,
    ] {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(
        "\nTypical loop: state -> screenshot -> touch -> wait_idle -> state.\n\
         Coordinates are normalized: 0,0 is the top-left corner, 1,1 the bottom-right.\n\
         `uniform: true` means nothing has drawn yet; wait rather than retry the input.\n\
         `timed_out: true` from wait_idle means the screen never settled; the next\n\
         screenshot may catch a half-drawn frame.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}
