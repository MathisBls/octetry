use crate::{DissectionContext, FieldSpec, Input, LayerView, ProtocolId, Stop};
use std::{collections::HashMap, fmt};

/// Dispatch key leading to a dissector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Route {
    /// Link type of the capture.
    LinkType(u16),
    /// EtherType.
    EtherType(u16),
    /// Content of an Ethernet frame that announces its length (IEEE 802.3).
    LengthFrame,
    /// Service of an LLC header (IEEE 802.2).
    LlcService(u8),
    /// IP protocol number.
    IpProtocol(u8),
    /// TCP port.
    TcpPort(u16),
    /// UDP port.
    UdpPort(u16),
}

/// Why bytes remain opaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpaqueReason {
    /// Application data without a dissector: a normal situation.
    Data,
    /// Non-initial IP fragment.
    Fragment,
    /// Encrypted data without the key.
    Encrypted,
    /// Announced protocol that is not supported.
    Unsupported,
    /// Dissection interrupted by an error or a limit.
    Aborted,
}

/// What comes after a layer.
#[derive(Debug, Clone, Copy)]
pub enum Next<'a> {
    /// Nothing after this layer.
    Done,
    /// Next layer, announced explicitly; a missing dissector is reported.
    Protocol(Route, Input<'a>),
    /// Likely candidates, by priority; a missing dissector is normal.
    Guess([Route; 2], Input<'a>),
    /// Payload that must not be interpreted.
    Opaque(OpaqueReason, Input<'a>),
}

/// Stateless dissector for one layer.
///
/// Do not keep state here: flow tracking belongs to reassembly.
pub trait Dissector: Sync {
    /// Decoded protocol.
    fn protocol(&self) -> ProtocolId;
    /// Whether the payload of a `Next::Guess` looks like this protocol. A TCP segment may
    /// start in the middle of a message: refusing it leaves it as data of the layer below.
    /// `Next::Protocol` does not ask.
    fn accepts(&self, _input: Input<'_>) -> bool {
        true
    }
    /// Decodes one layer. Fields emitted before a `Stop` are kept.
    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop>;
    /// Writes the summary from fields that were already decoded.
    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result;
}

/// Registry configuration error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    /// Two dissectors claim the same route.
    DuplicateRoute(Route),
}
impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateRoute(r) => write!(f, "route already registered: {r:?}"),
        }
    }
}
impl std::error::Error for RegistryError {}

/// Registry construction.
#[derive(Default)]
pub struct RegistryBuilder {
    routes: HashMap<Route, &'static dyn Dissector>,
    protocols: Vec<ProtocolId>,
}

impl RegistryBuilder {
    /// Associates a dissector with routes.
    pub fn register(
        &mut self,
        dissector: &'static dyn Dissector,
        routes: &[Route],
    ) -> Result<&mut Self, RegistryError> {
        for &route in routes {
            if self.routes.contains_key(&route) {
                return Err(RegistryError::DuplicateRoute(route));
            }
            self.routes.insert(route, dissector);
        }
        if !self.protocols.contains(&dissector.protocol()) {
            self.protocols.push(dissector.protocol());
        }
        Ok(self)
    }
    /// Freezes the registry.
    pub fn build(self) -> DissectorRegistry {
        DissectorRegistry { routes: self.routes, protocols: self.protocols }
    }
}

/// Immutable registry, shareable between threads without locks.
pub struct DissectorRegistry {
    routes: HashMap<Route, &'static dyn Dissector>,
    protocols: Vec<ProtocolId>,
}

impl DissectorRegistry {
    /// Dissector for a route.
    pub fn lookup(&self, route: Route) -> Option<&'static dyn Dissector> {
        self.routes.get(&route).copied()
    }
    /// Field dictionary: filters and completion.
    pub fn fields(&self) -> impl Iterator<Item = &'static FieldSpec> {
        self.protocols
            .iter()
            .flat_map(|p| std::iter::once(&p.spec().root).chain(p.spec().fields.iter().copied()))
    }
}
