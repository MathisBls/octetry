//! Dissectors for Ethernet.
//!
//! Each module holds the static field descriptions and the dissector of one
//! protocol. Specifications and limitations are listed in `docs/protocols/`.
#![forbid(unsafe_code)]

pub mod ethernet;

use octetry_core::{DissectorRegistry, RegistryBuilder, RegistryError, Route};

/// Registers every dissector of this crate.
pub fn register_all(builder: &mut RegistryBuilder) -> Result<(), RegistryError> {
    builder
        .register(&ethernet::Ethernet, &[Route::LinkType(1)])?;
    Ok(())
}

/// Registry holding every dissector of this crate.
pub fn default_registry() -> Result<DissectorRegistry, RegistryError> {
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder)?;
    Ok(builder.build())
}
