//! Dissection contracts and engine.
//!
//! [`Engine::dissect`] turns a [`CapturedPacket`] into a [`Dissection`]: an owned,
//! reusable result read through a [`DissectionView`]. Problems never surface as Rust
//! errors; they are recorded as located [`Diagnostic`]s next to the partial result.
#![forbid(unsafe_code)]

mod context;
mod diagnostic;
mod engine;
mod packet;
mod registry;
mod spec;
mod text;
mod tree;
mod value;

pub use context::{DissectionContext, Input, PseudoHeader};
pub use diagnostic::{Diagnostic, DiagnosticKind, Severity, Stop};
pub use engine::{Detail, Engine, ResourceLimits};
pub use packet::{
    Address, ByteRange, CapturedPacket, Endpoints, LinkType, PacketMetadata, Timestamp,
};
pub use registry::{
    Dissector, DissectorRegistry, Next, OpaqueReason, RegistryBuilder, RegistryError, Route,
};
pub use spec::{Base, FieldKind, FieldSpec, ProtocolId, ProtocolSpec};
pub use text::is_unsafe_char;
pub use tree::{
    Dissection, DissectionView, FieldNode, FieldRef, FieldTree, Layer, LayerView, NodeId,
    PacketStatus, Undissected,
};
pub use value::{BuiltText, FieldValue, StoredValue};

#[cfg(test)]
mod tests;
