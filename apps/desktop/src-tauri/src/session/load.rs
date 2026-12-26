//! Reads a capture from start to end and fills the index.

use super::{Listener, Session, index::Analysed, lock, spawn};
use crate::dto::AppError;
use octetry_capfile::{CaptureReader, PacketLocation, ReadError, TimestampPrecision};
use octetry_core::Dissection;
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    sync::{Arc, atomic::Ordering},
};

/// Packets added to the shared index at a time.
pub(super) const LOAD_BATCH: usize = 1024;
/// Each packet costs 40 bytes of memory: about 2 GB at most.
const MAX_PACKETS: usize = 50_000_000;

impl Session {
    /// Opens a file and starts reading it.
    pub fn open(id: u64, path: &Path, listener: Arc<dyn Listener>) -> Result<Arc<Self>, AppError> {
        // Opening a pipe or a device could wait forever.
        let kind = fs::metadata(path).map_err(|e| AppError::new("open", e))?;
        if !kind.is_file() {
            return Err(AppError::new("open", "this is not a regular file"));
        }
        let file = File::open(path).map_err(|e| AppError::new("open", e))?;
        let session = Arc::new(Self::new(id, path.to_owned(), None, listener)?);
        let reader = CaptureReader::new(file).map_err(|e| AppError::new("format", e))?;
        session.run(move || Ok(reader))?;
        Ok(session)
    }

    pub(super) fn run<R: Read + Send + 'static>(
        self: &Arc<Self>,
        open: impl FnOnce() -> Result<CaptureReader<R>, ReadError> + Send + 'static,
    ) -> Result<(), AppError> {
        self.listener.status(self.status());
        let session = self.clone();
        spawn("reader", move || {
            let end = open().map_err(|e| e.to_string()).and_then(|reader| session.load(reader));
            session.finish(end);
        })?;
        let session = self.clone();
        spawn("status", move || session.report())
    }

    fn load<R: Read>(&self, mut reader: CaptureReader<R>) -> Result<(), String> {
        let mut batch = Vec::with_capacity(self.batch);
        let mut dissection = Dissection::default();
        let mut flows = lock(&self.flows);
        let local = self.live.as_ref().map_or(&[][..], |live| &live.addresses);
        let mut count = 0;
        let end = loop {
            if self.closed.load(Ordering::Acquire) {
                break Ok(());
            }
            let analysed = match reader.next_packet() {
                Ok(Some(packet)) => {
                    Analysed::new(&self.engine, packet, &mut dissection, &mut flows, local)
                }
                Ok(None) => break Ok(()),
                Err(error) => break Err(error.to_string()),
            };
            if count == MAX_PACKETS {
                self.stop();
                break Err(format!("octetry shows at most {MAX_PACKETS} packets"));
            }
            count += 1;
            if let Some(location) = reader.location() {
                batch.push((analysed, location));
            }
            if batch.len() >= self.batch {
                self.publish(&mut batch, reader.precision(), reader.position());
            }
        };
        self.publish(&mut batch, reader.precision(), reader.position());
        end
    }

    fn finish(&self, end: Result<(), String>) {
        let mut data = self.data_mut();
        data.error = end.err();
        if let Some(live) = &self.live
            && let Some(error) = lock(&live.error).take()
        {
            data.error = Some(error);
        }
        data.finished = true;
    }

    fn publish(
        &self,
        batch: &mut Vec<(Analysed, PacketLocation)>,
        precision: TimestampPrecision,
        read_bytes: u64,
    ) {
        let mut data = self.data_mut();
        data.precision = Some(precision);
        data.read_bytes = read_bytes;
        for (packet, location) in batch.drain(..) {
            data.add(packet, location);
        }
    }
}
