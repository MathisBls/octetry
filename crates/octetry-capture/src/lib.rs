//! Live capture through libpcap or Npcap, loaded when first used.
//!
//! Nothing links to the capture library: a program using this crate builds and starts without it,
//! and gets [`CaptureError::Unavailable`] with installation advice when it tries to capture.
//!
//! See `docs/capture.md` for what has and has not been verified.
#![deny(unsafe_code)]

mod capture;
mod error;
#[allow(unsafe_code, reason = "the only module that calls the C library")]
mod ffi;
mod interface;
mod programs;

pub use capture::{Capture, Event, MAX_SNAPLEN, Options, Stats, StopHandle};
pub use error::{CaptureError, Unavailable};
pub use interface::{Interface, InterfaceFlags, interfaces};
pub use programs::{Program, Programs, SocketKind, Sockets};

/// Tells whether the capture library can be used, without opening anything.
///
/// A failure is not remembered: calling again after the user has installed the library works.
pub fn check_available() -> Result<(), CaptureError> {
    ffi::Api::get().map(|_| ())
}

#[cfg(test)]
mod tests;
