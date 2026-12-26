#![no_main]

use octetry_core::Engine;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> =
    LazyLock::new(|| octetry_fuzz::engine(&octetry_protocols::tls::Tls));

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    octetry_fuzz::run(&ENGINE, data);
    octetry_protocols::tls::client_hello_sni(data);
});
