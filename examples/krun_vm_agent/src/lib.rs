//! Turns a GUI microVM into something an agent can drive and assert on.
//!
//! The pieces: a display backend that owns the framebuffer (`vm_backend`), a
//! control socket that serves it (`server`), and an optional window that only
//! observes. The socket answers with hashes and PNGs from the same buffer the
//! window shows, so a test can assert on a hash in CI and a person can watch the
//! same run in a window.

pub mod image;
pub mod protocol;
pub mod server;

pub use server::{AgentControl, serve, socket_protocol};
