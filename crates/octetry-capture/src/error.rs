use std::fmt;
use thiserror::Error;

/// Why a capture could not start or continue. Messages are meant to be shown to the user.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CaptureError {
    /// libpcap or Npcap is missing or unusable on this machine.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
    /// The user may not capture on this interface.
    #[error("permission denied on interface {interface}: {detail}. {}", permission_advice())]
    PermissionDenied {
        /// Interface asked for.
        interface: String,
        /// Message of the capture library.
        detail: String,
    },
    /// No interface has this name.
    #[error("unknown interface {interface}: {detail}")]
    UnknownInterface {
        /// Interface asked for.
        interface: String,
        /// Message of the capture library.
        detail: String,
    },
    /// The interface exists but is not up.
    #[error("interface {interface} is not up")]
    InterfaceDown {
        /// Interface asked for.
        interface: String,
    },
    /// The capture filter does not compile for this interface.
    #[error("invalid capture filter \"{filter}\": {detail}")]
    BadFilter {
        /// Filter asked for.
        filter: String,
        /// Message of the capture library.
        detail: String,
    },
    /// Any other failure reported by the capture library.
    #[error("cannot {operation}: {detail}")]
    Library {
        /// What was being done, as a verb phrase.
        operation: &'static str,
        /// Message of the capture library.
        detail: String,
    },
}

/// The capture library cannot be used. The display text says what to install.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub struct Unavailable {
    pub(crate) problem: String,
}

impl Unavailable {
    /// The technical cause, without the advice.
    pub fn problem(&self) -> &str {
        &self.problem
    }
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "live capture is not available: {}. {}", self.problem, install_advice())
    }
}

fn install_advice() -> &'static str {
    if cfg!(windows) {
        "To capture, download Npcap from https://npcap.com, run its installer yourself, then try \
         again. octetry cannot include Npcap because of its license. Capture files can be read \
         without it"
    } else if cfg!(target_os = "macos") {
        "libpcap is normally part of macOS. Capture files can be read without it"
    } else {
        "To capture, install the libpcap package of your distribution (libpcap0.8 or libpcap0.8t64 \
         on Debian and Ubuntu, libpcap on Fedora and Arch), then try again. Capture files can be \
         read without it"
    }
}

fn permission_advice() -> &'static str {
    if cfg!(windows) {
        "Npcap may have been installed for administrators only: reinstall it without that option, \
         or run octetry as administrator"
    } else if cfg!(target_os = "macos") {
        "Your user needs read access to the /dev/bpf* devices"
    } else {
        "The program needs the CAP_NET_RAW capability, and CAP_NET_ADMIN for promiscuous mode"
    }
}
