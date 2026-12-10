//! Dissectors for Ethernet, IPv4 and TCP.
//!
//! Each module holds the static field descriptions and the dissector of one
//! protocol. Specifications and limitations are listed in `docs/protocols/`.
#![forbid(unsafe_code)]

mod checksum;
pub mod ethernet;
pub mod ipv4;
pub mod tcp;

use octetry_core::{DissectorRegistry, RegistryBuilder, RegistryError, Route};

/// Registers every dissector of this crate.
pub fn register_all(builder: &mut RegistryBuilder) -> Result<(), RegistryError> {
    builder
        .register(&ethernet::Ethernet, &[Route::LinkType(1)])?
        .register(&ipv4::Ipv4, &[Route::EtherType(0x0800)])?
        .register(&tcp::Tcp, &[Route::IpProtocol(6)])?;
    Ok(())
}

/// Registry holding every dissector of this crate.
pub fn default_registry() -> Result<DissectorRegistry, RegistryError> {
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder)?;
    Ok(builder.build())
}
