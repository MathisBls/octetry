//! The files in `fixtures/` are exactly what the generator produces.
#![allow(clippy::unwrap_used, reason = "test code")]

use std::{collections::BTreeSet, fs};

#[test]
fn committed_fixtures_are_up_to_date() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");
    let mut expected = BTreeSet::new();
    for (name, bytes) in
        octetry_testkit::fixtures().into_iter().chain([octetry_testkit::https_keys()])
    {
        assert!(fs::read(format!("{dir}/{name}")).unwrap() == bytes, "{name} differs");
        expected.insert(name.to_owned());
    }
    let present: BTreeSet<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| {
            name.ends_with(".pcap") || name.ends_with(".pcapng") || name.ends_with(".txt")
        })
        .collect();
    assert_eq!(present, expected);
}
