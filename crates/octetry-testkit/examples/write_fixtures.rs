//! Regenerates the `fixtures/` directory.

fn main() -> std::io::Result<()> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");
    for (name, bytes) in
        octetry_testkit::fixtures().into_iter().chain([octetry_testkit::https_keys()])
    {
        std::fs::write(format!("{dir}/{name}"), bytes)?;
        println!("{name}");
    }
    Ok(())
}
