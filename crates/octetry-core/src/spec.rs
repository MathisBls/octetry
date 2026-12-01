use std::{fmt, ptr};

/// Display base of an integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// Decimal.
    Dec,
    /// Hexadecimal.
    Hex,
}

/// Semantic type: drives formatting and filter typing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldKind {
    /// Protocol root.
    Protocol,
    /// Group of sub-fields.
    Group,
    /// Boolean.
    Bool,
    /// Unsigned integer.
    Unsigned(Base),
    /// Signed integer.
    Signed,
    /// Transport port.
    Port,
    /// MAC address.
    Mac,
    /// IPv4 address.
    Ipv4,
    /// IPv6 address.
    Ipv6,
    /// Instant.
    Timestamp,
    /// Bytes.
    Bytes,
    /// Text.
    Text,
}

/// Static description of a field, shared by all its occurrences.
#[derive(Debug)]
pub struct FieldSpec {
    /// Technical name, used by filters and exports (`udp.srcport`).
    pub name: &'static str,
    /// Human-readable name.
    pub label: &'static str,
    /// Semantic type.
    pub kind: FieldKind,
    /// Additional names; several fields may share an alias (`udp.port`).
    pub aliases: &'static [&'static str],
    /// Label of an enumerated value, computed only on display.
    pub value_name: Option<fn(u64) -> Option<&'static str>>,
}

impl FieldSpec {
    /// Field without alias or enumeration.
    pub const fn new(name: &'static str, label: &'static str, kind: FieldKind) -> Self {
        Self { name, label, kind, aliases: &[], value_name: None }
    }
    /// Adds aliases.
    pub const fn with_aliases(mut self, aliases: &'static [&'static str]) -> Self {
        self.aliases = aliases;
        self
    }
    /// Adds the label table.
    pub const fn with_names(mut self, f: fn(u64) -> Option<&'static str>) -> Self {
        self.value_name = Some(f);
        self
    }
}

/// Static description of a protocol.
#[derive(Debug)]
pub struct ProtocolSpec {
    /// Root node; `root.name` is also the presence filter (`udp`).
    pub root: FieldSpec,
    /// Short name for the "Protocol" column.
    pub short_name: &'static str,
    /// Every field emitted, for filter validation and completion.
    pub fields: &'static [&'static FieldSpec],
}

/// Protocol identity: the address of its unique `static`.
/// No central enum has to change to add a protocol.
#[derive(Clone, Copy)]
pub struct ProtocolId(&'static ProtocolSpec);

impl ProtocolId {
    /// Call this only with a `static`, never a `const` (whose address is not unique).
    pub const fn of(spec: &'static ProtocolSpec) -> Self {
        Self(spec)
    }
    /// Associated description.
    pub const fn spec(self) -> &'static ProtocolSpec {
        self.0
    }
}
impl PartialEq for ProtocolId {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.0, other.0)
    }
}
impl Eq for ProtocolId {}
impl fmt::Debug for ProtocolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProtocolId({})", self.0.root.name)
    }
}
