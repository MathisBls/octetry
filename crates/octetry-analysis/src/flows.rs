use crate::input::{Input, datagram_engine, datagram_input, input};
use octetry_core::{CapturedPacket, DissectionView, Engine, RegistryError};
use octetry_reassembly::{Defragmenter, FragmentSource, FragmentStatus};

/// Turns packets into whole transport units, joining IP fragments on the way.
pub struct Flows {
    defragmenter: Defragmenter,
    engine: Engine,
}

impl Flows {
    /// Starts without any pending fragment.
    pub fn new() -> Result<Self, RegistryError> {
        Ok(Self { defragmenter: Defragmenter::default(), engine: datagram_engine()? })
    }

    /// Calls `visit` at most once, never with a fragment. The second argument lists the
    /// packets that carried the unit if it was cut, the last one included.
    ///
    /// Needs a dissection at `Detail::Fields`.
    pub fn push(
        &mut self,
        packet: CapturedPacket<'_>,
        view: DissectionView<'_>,
        visit: impl FnOnce(Input<'_>, &[FragmentSource]),
    ) {
        match input(packet, view) {
            Some(Input::Fragment(fragment)) => {
                let FragmentStatus::Complete(datagram) = self.defragmenter.push(&fragment).status
                else {
                    return;
                };
                if let Some(whole) = datagram_input(&self.engine, &datagram, packet.metadata) {
                    visit(whole, &datagram.sources);
                }
            }
            Some(whole) => visit(whole, &[]),
            None => {}
        }
    }
}
