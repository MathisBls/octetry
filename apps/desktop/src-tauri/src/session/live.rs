//! Captures an interface into a temporary file, which is read like any other.
//!
//! The capture runs in this process or, on Linux without the right to capture, in a `helper`.

use super::{Listener, Session, TICK, helper, lock, programs::Owners, spawn, temporary::Temporary};
use crate::{dto::AppError, source::Tail};
use octetry_capfile::{CaptureReader, PcapngWriter};
use octetry_capture::{Capture, CaptureError, Event, Options, StopHandle};
use std::{
    fs::File,
    io::{BufWriter, Write},
    net::IpAddr,
    process::ChildStdin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// A capture forgotten overnight must not fill the disk.
const MAX_BYTES: u64 = 8 << 30;

/// Where packets come from.
enum Source {
    Here(Capture),
    Helper(helper::Helper),
}

/// Ends a capture.
pub(super) enum Stop {
    Here(StopHandle),
    /// Closing the input of the helper is what stops it.
    Helper(Mutex<Option<ChildStdin>>),
}

impl Stop {
    pub(super) fn stop(&self) {
        match self {
            Self::Here(handle) => handle.stop(),
            Self::Helper(input) => drop(lock(input).take()),
        }
    }
}

pub(super) fn options(filter: &str) -> Options {
    Options {
        filter: Some(filter.trim().to_owned()).filter(|text| !text.is_empty()),
        ..Default::default()
    }
}

fn open(interface: &str, filter: &str) -> Result<(Source, Stop), AppError> {
    match Capture::open(interface, &options(filter)) {
        Ok(capture) => {
            let stop = Stop::Here(capture.stop_handle());
            Ok((Source::Here(capture), stop))
        }
        Err(CaptureError::PermissionDenied { .. }) if cfg!(target_os = "linux") => {
            let (helper, input) = helper::start(interface, filter)?;
            Ok((Source::Helper(helper), Stop::Helper(Mutex::new(Some(input)))))
        }
        Err(error) => Err(AppError::new("capture", error)),
    }
}

/// Live side of a session.
pub(super) struct Live {
    pub(super) stop: Stop,
    pub(super) dropped: Arc<AtomicU64>,
    /// The temporary file is complete.
    pub(super) written: Arc<AtomicBool>,
    pub(super) error: Arc<Mutex<Option<String>>>,
    /// Addresses of the interface: they tell incoming packets from outgoing ones.
    pub(super) addresses: Vec<IpAddr>,
    pub(super) temporary: Temporary,
    pub(super) owners: Mutex<Owners>,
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
        let (source, stop) = open(interface, filter)?;
        let temporary = Temporary::new().map_err(|e| AppError::new("temporary", e))?;
        let path = temporary.capture();
        let mut file = File::create_new(&path).map_err(|e| AppError::new("temporary", e))?;
        let live = Live {
            stop,
            dropped: Arc::default(),
            written: Arc::default(),
            error: Arc::default(),
            addresses,
            temporary,
            owners: Mutex::default(),
        };
        let (written, dropped) = (live.written.clone(), live.dropped.clone());
        let failure = live.error.clone();
        let mut session = Self::new(id, path.clone(), Some(live), listener)?;
        session.name = label.to_owned();
        session.batch = 1;
        let session = Arc::new(session);

        let tail = Tail::new(&path, written.clone()).map_err(|e| AppError::new("temporary", e))?;
        let recorder = move || {
            let lost = |count| dropped.store(count, Ordering::Relaxed);
            let result = match source {
                Source::Here(mut capture) => PcapngWriter::new(BufWriter::new(file))
                    .map_err(|e| e.to_string())
                    .and_then(|mut writer| record(&mut capture, &mut writer, lost)),
                Source::Helper(helper) => helper.copy(&mut file, lost),
            };
            if let Err(message) = result {
                *lock(&failure) = Some(message);
            }
            written.store(true, Ordering::Release);
        };
        spawn("capture", recorder)?;
        // The reader waits for the first packet: it is created on its own thread.
        if let Err(error) = session.run(move || CaptureReader::new(tail)) {
            session.close();
            return Err(error);
        }
        let watcher = session.clone();
        // The capture is worth having without the names of the programs.
        let _ = spawn("programs", move || watcher.watch_programs());
        Ok(session)
    }
}

/// Copies packets from the interface to the writer until stopped.
pub(super) fn record(
    capture: &mut Capture,
    writer: &mut PcapngWriter<impl Write>,
    mut lost: impl FnMut(u64),
) -> Result<(), String> {
    writer.flush().map_err(|e| e.to_string())?;
    let mut flushed = std::time::Instant::now();
    let mut size = 0;
    loop {
        match capture.next_packet().map_err(|e| e.to_string())? {
            Event::Packet(packet) => {
                writer.write_packet(packet).map_err(|e| e.to_string())?;
                size += packet.data.len() as u64 + 32;
                if size > MAX_BYTES {
                    writer.flush().map_err(|e| e.to_string())?;
                    return Err(format!("the capture reached its limit of {} GB", MAX_BYTES >> 30));
                }
            }
            Event::Timeout => {}
            Event::Stopped => return writer.flush().map_err(|e| e.to_string()),
        }
        if flushed.elapsed() >= TICK {
            flushed = std::time::Instant::now();
            writer.flush().map_err(|e| e.to_string())?;
            if let Ok(stats) = capture.stats() {
                lost(u64::from(stats.dropped) + u64::from(stats.interface_dropped));
            }
        }
    }
}
