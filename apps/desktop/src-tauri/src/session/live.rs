//! Captures an interface into a temporary file, which is read like any other.

use super::{Listener, Session, TICK, lock, spawn, temporary::Temporary};
use crate::{dto::AppError, source::Tail};
use octetry_capfile::{CaptureReader, PcapngWriter};
use std::{
    fs::File,
    io::BufWriter,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// A capture forgotten overnight must not fill the disk.
const MAX_BYTES: u64 = 8 << 30;

/// Live side of a session.
pub(super) struct Live {
    pub(super) stop: octetry_capture::StopHandle,
    pub(super) dropped: Arc<AtomicU64>,
    /// The temporary file is complete.
    pub(super) written: Arc<AtomicBool>,
    pub(super) error: Arc<Mutex<Option<String>>>,
    /// Addresses of the interface: they tell incoming packets from outgoing ones.
    pub(super) addresses: Vec<IpAddr>,
    pub(super) temporary: Temporary,
}

impl Session {
    /// Starts a live capture, written to a temporary file which is read like any other.
    pub fn capture(
        id: u64,
        interface: &str,
        label: &str,
        addresses: Vec<IpAddr>,
        filter: &str,
        listener: Arc<dyn Listener>,
    ) -> Result<Arc<Self>, AppError> {
        let options = octetry_capture::Options {
            filter: Some(filter.trim().to_owned()).filter(|text| !text.is_empty()),
            ..Default::default()
        };
        let mut capture = octetry_capture::Capture::open(interface, &options)
            .map_err(|e| AppError::new("capture", e))?;
        let temporary = Temporary::new().map_err(|e| AppError::new("temporary", e))?;
        let path = temporary.capture();
        let file = File::create_new(&path).map_err(|e| AppError::new("temporary", e))?;
        let live = Live {
            stop: capture.stop_handle(),
            dropped: Arc::default(),
            written: Arc::default(),
            error: Arc::default(),
            addresses,
            temporary,
        };
        let (written, dropped) = (live.written.clone(), live.dropped.clone());
        let failure = live.error.clone();
        let mut session = Self::new(id, path.clone(), Some(live), listener)?;
        session.name = label.to_owned();
        session.batch = 1;
        let session = Arc::new(session);

        let mut writer = PcapngWriter::new(BufWriter::new(file))
            .and_then(|mut writer| writer.flush().map(|()| writer))
            .map_err(|e| AppError::new("temporary", e))?;
        let tail = Tail::new(&path, written.clone()).map_err(|e| AppError::new("temporary", e))?;
        let recorder = move || {
            let result = record(&mut capture, &mut writer, &dropped);
            if let Err(message) = result {
                *lock(&failure) = Some(message);
            }
            drop(writer);
            written.store(true, Ordering::Release);
        };
        spawn("capture", recorder)?;
        // The reader waits for the first packet: it is created on its own thread.
        if let Err(error) = session.run(move || CaptureReader::new(tail)) {
            session.close();
            return Err(error);
        }
        Ok(session)
    }
}

/// Copies packets from the interface to the file until stopped.
fn record(
    capture: &mut octetry_capture::Capture,
    writer: &mut PcapngWriter<BufWriter<File>>,
    dropped: &AtomicU64,
) -> Result<(), String> {
    let mut flushed = std::time::Instant::now();
    let mut size = 0;
    loop {
        match capture.next_packet().map_err(|e| e.to_string())? {
            octetry_capture::Event::Packet(packet) => {
                writer.write_packet(packet).map_err(|e| e.to_string())?;
                size += packet.data.len() as u64 + 32;
                if size > MAX_BYTES {
                    writer.flush().map_err(|e| e.to_string())?;
                    return Err(format!("the capture reached its limit of {} GB", MAX_BYTES >> 30));
                }
            }
            octetry_capture::Event::Timeout => {}
            octetry_capture::Event::Stopped => return writer.flush().map_err(|e| e.to_string()),
        }
        if flushed.elapsed() >= TICK {
            flushed = std::time::Instant::now();
            writer.flush().map_err(|e| e.to_string())?;
            if let Ok(stats) = capture.stats() {
                let lost = u64::from(stats.dropped) + u64::from(stats.interface_dropped);
                dropped.store(lost, Ordering::Relaxed);
            }
        }
    }
}
