use crate::{ByteRange, ProtocolId, Route};
use std::fmt;

/// Severity, derived from the `DiagnosticKind` so that both always agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Information: the packet itself is not at fault.
    Note,
    /// Non-blocking oddity.
    Warning,
    /// Data that contradicts the specification.
    Error,
}

/// Nature of the problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiagnosticKind {
    /// The bytes existed on the wire but were not captured (snaplen).
    CaptureTruncated {
        /// Bytes required.
        needed: u32,
        /// Captured bytes left.
        available: u32,
    },
    /// The bytes belong to a later IP fragment.
    ContinuesInFragment {
        /// Bytes required.
        needed: u32,
        /// Bytes left in this fragment.
        available: u32,
    },
    /// The packet ends before the structure does: it is malformed.
    UnexpectedEnd {
        /// Bytes required.
        needed: u32,
        /// Bytes left according to the announced lengths.
        available: u32,
    },
    /// An announced length is impossible or inconsistent.
    InvalidLength {
        /// Value read.
        declared: u32,
        /// Smallest acceptable value.
        min: u32,
        /// Largest acceptable value.
        max: u32,
    },
    /// Unexpected version.
    InvalidVersion {
        /// Version read.
        found: u8,
    },
    /// Field value forbidden by the specification.
    MalformedField,
    /// Checksum that was actually computed and differs.
    InvalidChecksum {
        /// Value read.
        found: u16,
        /// Value computed.
        computed: u16,
    },
    /// No dissector for this route.
    UnsupportedProtocol(Route),
    /// Resource limit reached; dissection stops there.
    ResourceLimit,
    /// Documented, non-blocking oddity.
    Anomaly(&'static str),
}

impl DiagnosticKind {
    /// Associated severity.
    pub const fn severity(&self) -> Severity {
        match self {
            Self::CaptureTruncated { .. }
            | Self::ContinuesInFragment { .. }
            | Self::UnsupportedProtocol(_) => Severity::Note,
            Self::InvalidChecksum { .. } | Self::ResourceLimit | Self::Anomaly(_) => {
                Severity::Warning
            }
            Self::UnexpectedEnd { .. }
            | Self::InvalidLength { .. }
            | Self::InvalidVersion { .. }
            | Self::MalformedField => Severity::Error,
        }
    }
    /// True when bytes are missing through no fault of the packet.
    pub const fn is_incomplete(&self) -> bool {
        matches!(self, Self::CaptureTruncated { .. } | Self::ContinuesInFragment { .. })
    }
}

impl fmt::Display for DiagnosticKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaptureTruncated { needed, available } => {
                write!(f, "not captured: {needed} bytes needed, {available} available")
            }
            Self::ContinuesInFragment { needed, available } => {
                write!(f, "continues in another fragment: {needed} bytes needed, {available} here")
            }
            Self::UnexpectedEnd { needed, available } => {
                write!(f, "unexpected end: {needed} bytes needed, {available} available")
            }
            Self::InvalidLength { declared, min, max } => {
                write!(f, "invalid length {declared}, expected {min} to {max}")
            }
            Self::InvalidVersion { found } => write!(f, "invalid version {found}"),
            Self::MalformedField => f.write_str("malformed field"),
            Self::InvalidChecksum { found, computed } => {
                write!(f, "invalid checksum 0x{found:04x}, computed 0x{computed:04x}")
            }
            Self::UnsupportedProtocol(route) => match route {
                Route::LinkType(v) => write!(f, "unsupported link type {v}"),
                Route::EtherType(v) => write!(f, "unsupported EtherType 0x{v:04x}"),
                Route::IpProtocol(v) => write!(f, "unsupported IP protocol {v}"),
                Route::TcpPort(v) => write!(f, "unsupported TCP port {v}"),
                Route::UdpPort(v) => write!(f, "unsupported UDP port {v}"),
            },
            Self::ResourceLimit => f.write_str("resource limit reached"),
            Self::Anomaly(text) => f.write_str(text),
        }
    }
}

/// Located problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostic {
    /// Nature.
    pub kind: DiagnosticKind,
    /// Protocol being decoded; `None` if the engine itself is the origin.
    pub protocol: Option<ProtocolId>,
    /// Bytes concerned.
    pub range: ByteRange,
}

/// Proof that a diagnostic was submitted. It cannot be built outside this crate,
/// so a dissector cannot fail silently.
#[derive(Debug)]
pub struct Stop(pub(crate) ());
