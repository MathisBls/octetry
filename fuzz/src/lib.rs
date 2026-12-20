//! Shared harness: checks the invariants of `octetry_testkit::check` on one dissector.

use octetry_core::{Dissector, Engine, RegistryBuilder, ResourceLimits, Route};
use octetry_testkit::{check, packet};

/// Engine with every dissector, `entry` being reachable directly on link type 1000.
pub fn engine(entry: &'static dyn Dissector) -> Engine {
    let mut builder = RegistryBuilder::default();
    octetry_protocols::register_all(&mut builder).expect("valid registry");
    builder.register(entry, &[Route::LinkType(1000)]).expect("free route");
    Engine::new(builder.build(), ResourceLimits::default())
}

/// The first two bytes give how many bytes the capture lost; the rest is the packet.
pub fn run(engine: &Engine, input: &[u8]) {
    let Some((lost, data)) = input.split_first_chunk::<2>() else { return };
    let Ok(len) = u32::try_from(data.len()) else { return };
    let original_len = len.saturating_add(u16::from_le_bytes(*lost).into());
    check(engine, ResourceLimits::default(), packet(data, original_len, 1000));
}
