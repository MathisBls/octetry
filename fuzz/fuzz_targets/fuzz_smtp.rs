#![no_main]

use octetry_core::Engine;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> =
    LazyLock::new(|| octetry_fuzz::engine(&octetry_protocols::commands::smtp::DISSECTOR));

libfuzzer_sys::fuzz_target!(|data: &[u8]| octetry_fuzz::run(&ENGINE, data));
