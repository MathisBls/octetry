//! An open capture: a file read in the background, an index of its packets, and what the
//! interface asks about them. Packets themselves stay in the file.
//!
//! - `load`: reads the file and fills the index
//! - `live`: captures an interface into a temporary file, read like any other
//! - `helper`: captures with administrator rights on Linux
//! - `index`: what is remembered of each packet
//! - `view`: rows, one packet in full, traffic over time
//! - `filter`: narrows the list in the background
//! - `conversations`: who talked to whom, and what was said
//! - `programs`: which program is behind each conversation
//! - `save`: exports packets
//! - `temporary`: private folder of a live capture

mod conversations;
mod filter;
mod helper;
mod index;
mod live;
mod load;
mod programs;
mod save;
mod temporary;
#[cfg(test)]
mod tests;
mod view;

use crate::dto::{AppError, FilterStatus, State, Status};
pub use conversations::key_log;
use filter::ActiveFilter;
pub use helper::run_if_asked;
use index::Data;
use live::Live;
use load::LOAD_BATCH;
use octetry_analysis::Flows;
use octetry_core::{Engine, Timestamp};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
pub use temporary::sweep;

/// Pace of what is sent to the interface.
const TICK: Duration = Duration::from_millis(100);

/// Receives what the interface must know without asking.
pub trait Listener: Send + Sync {
    fn status(&self, status: Status);
    fn filter(&self, status: FilterStatus);
}

pub struct Session {
    pub id: u64,
    name: String,
    path: PathBuf,
    engine: Engine,
    /// Fragments waiting for the rest of their datagram, used by the reading thread.
    flows: Mutex<Flows>,
    data: RwLock<Data>,
    filter: Mutex<Option<ActiveFilter>>,
    generation: AtomicU64,
    closed: AtomicBool,
    saved: AtomicBool,
    /// Held while saving: one export at a time.
    saving: Mutex<()>,
    live: Option<Live>,
    /// Packets shown at a time while reading.
    batch: usize,
    listener: Arc<dyn Listener>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn engine() -> Result<Engine, AppError> {
    let registry =
        octetry_protocols::default_registry().map_err(|e| AppError::new("internal", e))?;
    Ok(Engine::new(registry, octetry_core::ResourceLimits::default()))
}

fn new_flows() -> Result<Flows, AppError> {
    Flows::new().map_err(|e| AppError::new("internal", e))
}

fn seconds(from: Timestamp, to: Timestamp) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let secs = to.secs.saturating_sub(from.secs) as f64;
    secs + (f64::from(to.nanos) - f64::from(from.nanos)) / 1e9
}

/// Row numbers are 32-bit; larger positions do not exist.
fn wide(position: u32) -> usize {
    usize::try_from(position).unwrap_or(usize::MAX)
}

impl Session {
    fn new(
        id: u64,
        path: PathBuf,
        live: Option<Live>,
        listener: Arc<dyn Listener>,
    ) -> Result<Self, AppError> {
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned();
        Ok(Self {
            id,
            name,
            path,
            engine: engine()?,
            flows: Mutex::new(new_flows()?),
            data: RwLock::default(),
            filter: Mutex::default(),
            generation: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            saved: AtomicBool::new(false),
            saving: Mutex::default(),
            live,
            batch: LOAD_BATCH,
            listener,
        })
    }

    fn data(&self) -> RwLockReadGuard<'_, Data> {
        self.data.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn data_mut(&self) -> RwLockWriteGuard<'_, Data> {
        self.data.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the background work. The session can still answer.
    pub fn close(&self) {
        self.stop();
        self.closed.store(true, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Ends the session for good, with the temporary file of a live capture. Background threads
    /// may still hold the session when the application exits: this does not wait for them.
    pub fn discard(&self) {
        self.close();
        if let Some(live) = &self.live {
            live.temporary.remove();
        }
    }

    /// Ends a live capture and keeps its packets.
    pub fn stop(&self) {
        if let Some(live) = &self.live {
            live.stop.stop();
        }
    }

    /// Sends the status while it changes.
    fn report(&self) {
        let mut sent = None;
        loop {
            let status = self.status();
            let key = (status.packets, status.read_bytes, status.state, status.dropped);
            if sent != Some(key) {
                sent = Some(key);
                self.listener.status(status.clone());
            }
            let over = matches!(status.state, State::Ready | State::Damaged);
            if over || self.closed.load(Ordering::Acquire) {
                return;
            }
            thread::sleep(TICK);
        }
    }

    pub fn status(&self) -> Status {
        let file_bytes = fs::metadata(&self.path).map_or(0, |meta| meta.len());
        let data = self.data();
        let state = match (data.finished, &data.error) {
            (true, Some(_)) => State::Damaged,
            (true, None) => State::Ready,
            (false, _) if self.live.is_some() => State::Live,
            (false, _) => State::Loading,
        };
        let mut protocols = data.protocols.clone();
        protocols.sort_by_key(|protocol| std::cmp::Reverse(protocol.count));
        let live = self.live.as_ref();
        Status {
            session: self.id,
            name: self.name.clone(),
            state,
            error: data.error.clone(),
            packets: data.index.len() as u64,
            problems: data.problems,
            truncated: data.truncated,
            bytes: data.bytes,
            read_bytes: data.read_bytes,
            file_bytes,
            duration: data.earliest.zip(data.latest).map_or(0.0, |(a, b)| seconds(a, b)),
            protocols,
            directed: live.is_some_and(|live| !live.addresses.is_empty()),
            dropped: live.map(|live| live.dropped.load(Ordering::Relaxed)),
            unsaved: live.is_some()
                && !data.index.is_empty()
                && !self.saved.load(Ordering::Acquire),
        }
    }
}

fn spawn(name: &str, work: impl FnOnce() + Send + 'static) -> Result<(), AppError> {
    let builder = thread::Builder::new().name(format!("octetry-{name}"));
    builder.spawn(work).map(drop).map_err(|e| AppError::new("internal", e))
}
