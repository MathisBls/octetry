use crate::{ListArgs, error::Error, input, list::List};
use octetry_capfile::TimestampPrecision;
use octetry_capture::{Capture, Event, Options};
use octetry_core::{Detail, Dissection};
use std::io::Write;

pub(crate) fn interfaces() -> Result<(), Error> {
    let found = octetry_capture::interfaces()?;
    let mut out = anstream::stdout().lock();
    for interface in found {
        let state = if interface.flags.up { "up" } else { "down" };
        let addresses: Vec<_> = interface.addresses.iter().map(ToString::to_string).collect();
        writeln!(out, "{}  [{state}]  {}", interface.name, addresses.join(", "))?;
        if let Some(description) = interface.description {
            writeln!(out, "    {description}")?;
        }
    }
    Ok(())
}

/// Runs until `count` packets were shown, or until the user interrupts the program: what is
/// saved is written out as soon as traffic pauses.
pub(crate) fn capture(
    interface: &str,
    options: &Options,
    count: Option<u64>,
    args: &ListArgs,
) -> Result<(), Error> {
    let engine = input::engine()?;
    let mut capture = Capture::open(interface, options)?;
    if let Some(warning) = capture.warning() {
        anstream::eprintln!("warning: {warning}");
    }
    let mut list = List::new(args, engine.registry(), TimestampPrecision::Micros)?;
    let mut dissection = Dissection::default();
    let mut shown = 0;
    while count.is_none_or(|count| shown < count) {
        match capture.next_packet()? {
            Event::Packet(packet) => {
                let view = engine.dissect(packet, Detail::Fields, &mut dissection);
                if list.packet(packet, view)? {
                    shown += 1;
                    list.flush()?;
                }
            }
            Event::Timeout => {}
            Event::Stopped => break,
        }
    }
    list.finish()?;
    let stats = capture.stats()?;
    if stats.dropped > 0 {
        anstream::eprintln!("{} packets were lost: the computer was too busy", stats.dropped);
    }
    Ok(())
}
