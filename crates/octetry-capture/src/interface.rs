use crate::{CaptureError, ffi::Api};
use std::net::IpAddr;

/// A network interface that the capture library can see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Name to give to [`Capture::open`](crate::Capture::open). On Windows it is a device path.
    pub name: String,
    /// Human description, when there is one. Prefer it for display on Windows.
    pub description: Option<String>,
    /// IPv4 and IPv6 addresses.
    pub addresses: Vec<IpAddr>,
    /// State.
    pub flags: InterfaceFlags,
}

/// State of an interface. Old libraries report only `loopback`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InterfaceFlags {
    /// Enabled by the administrator.
    pub up: bool,
    /// Operational, for instance with a cable plugged in.
    pub running: bool,
    /// Carries only traffic from this machine to itself.
    pub loopback: bool,
}

/// Lists the interfaces. The list can be empty when the user has no right to capture.
pub fn interfaces() -> Result<Vec<Interface>, CaptureError> {
    interfaces_with(&Api::get()?)
}

pub(crate) fn interfaces_with(api: &Api) -> Result<Vec<Interface>, CaptureError> {
    api.devices().map_err(|detail| CaptureError::Library { operation: "list interfaces", detail })
}
