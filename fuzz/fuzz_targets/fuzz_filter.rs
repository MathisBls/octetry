#![no_main]

use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_filter::{Filter, complete};
use octetry_testkit::packet;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let registry = octetry_protocols::default_registry().expect("valid registry");
    Engine::new(registry, ResourceLimits::default())
});

// The filter, then a zero byte, then an Ethernet frame.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let (source, frame) = data.split_at(end);
    let Ok(source) = std::str::from_utf8(source) else { return };
    let frame = frame.get(1..).unwrap_or_default();
    let Ok(len) = u32::try_from(frame.len()) else { return };

    complete(source, ENGINE.registry());
    match Filter::compile(source, ENGINE.registry()) {
        Ok(filter) => {
            let packet = packet(frame, len, 1);
            let mut out = Dissection::default();
            let fast = filter.matches(&packet, ENGINE.dissect(packet, filter.detail(), &mut out));
            let full = filter.matches(&packet, ENGINE.dissect(packet, Detail::Fields, &mut out));
            assert_eq!(fast, full, "the levels disagree");
        }
        Err(error) => {
            assert!(source.get(error.span()).is_some(), "span outside the text");
            error.render(source);
        }
    }
});
