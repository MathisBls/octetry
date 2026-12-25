//! Display filters: a query compiled against the fields known to a registry, then
//! evaluated on dissected packets.
//!
//! ```
//! use octetry_filter::Filter;
//!
//! let registry = octetry_protocols::default_registry()?;
//! let filter = Filter::compile("tcp.port in {80, 443} and not ip.src == 10.0.0.0/8", &registry)?;
//! # let _ = filter;
//! let error = Filter::compile("tcp.prot == 443", &registry).unwrap_err();
//! assert_eq!(error.to_string(), "unknown field `tcp.prot`, did you mean `tcp.port`?");
//! assert_eq!(error.span(), 0..8);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The language is described in `docs/filters.md`.
#![forbid(unsafe_code)]

mod error;
mod eval;
mod fields;
mod lexer;
mod parser;
mod value;

pub use error::{FilterError, FilterErrorKind};
pub use fields::{Suggestion, complete};

use octetry_core::{CapturedPacket, Detail, DissectionView, DissectorRegistry};

/// Longest filter accepted, in bytes.
pub const MAX_LENGTH: usize = 4096;
/// Deepest nesting of parentheses accepted.
pub const MAX_DEPTH: usize = 64;

/// Compiled filter: immutable, and shareable between threads.
#[derive(Debug, Clone)]
pub struct Filter {
    expr: eval::Expr,
}

impl Filter {
    /// Compiles `source`. An empty filter matches every packet.
    pub fn compile(source: &str, registry: &DissectorRegistry) -> Result<Self, FilterError> {
        parser::compile(source, registry).map(|expr| Self { expr })
    }

    /// True if the packet satisfies the filter. `view` must be the dissection of `packet`,
    /// at the level given by [`Filter::detail`] or above. Does not allocate.
    pub fn matches(&self, packet: &CapturedPacket<'_>, view: DissectionView<'_>) -> bool {
        self.expr.matches(packet, view)
    }

    /// Cheapest dissection level this filter can be evaluated on. Tests on fields need the
    /// tree; tests on protocols, on the frame and on the packet status do not.
    pub fn detail(&self) -> Detail {
        if self.expr.needs_fields() { Detail::Fields } else { Detail::Layers }
    }
}
