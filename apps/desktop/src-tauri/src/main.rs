//! Desktop application of the octetry packet analyzer.
#![forbid(unsafe_code)]
// No console window next to the application on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod dto;
mod present;
mod session;
mod source;
mod updates;

use dto::{
    AppError, Conversations, FilterStatus, Interface, PacketDetail, Query, Row, Saved, Status,
    Stream, Suggestion, Timeline,
};
use octetry_explain::Lang;
use session::{Listener, Session};
use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, path::BaseDirectory};
use tauri_plugin_dialog::DialogExt;

type Reply<T> = Result<T, AppError>;

/// Forwards session events to the window.
struct Window(AppHandle);

impl Listener for Window {
    // Emitting only fails while the window is closing: nobody is left to tell.
    fn status(&self, status: Status) {
        let _ = self.0.emit("status", status);
    }
    fn filter(&self, status: FilterStatus) {
        let _ = self.0.emit("filter", status);
    }
}

#[derive(Default)]
struct App {
    current: Mutex<Current>,
    /// Key file chosen by the user. Only its path is kept, and only until the application exits.
    keys: Mutex<Option<PathBuf>>,
}

#[derive(Default)]
struct Current {
    last_id: u64,
    closed: bool,
    session: Option<Arc<Session>>,
}

impl App {
    fn session(&self) -> Reply<Arc<Session>> {
        let current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        current.session.clone().ok_or_else(|| AppError::new("none", "no capture is open"))
    }

    /// The current session is kept if the new one cannot start.
    fn replace(&self, open: impl FnOnce(u64) -> Reply<Arc<Session>>) -> Reply<u64> {
        let lock = || self.current.lock().unwrap_or_else(PoisonError::into_inner);
        let id = {
            let mut current = lock();
            current.last_id += 1;
            current.last_id
        };
        // Not under the lock: a slow disk must not freeze the rest of the application.
        let session = open(id)?;
        let mut current = lock();
        if current.closed || current.session.as_ref().is_some_and(|newer| newer.id > id) {
            session.discard();
            return Err(AppError::new("replaced", "another capture was opened meanwhile"));
        }
        if let Some(old) = current.session.replace(session) {
            old.discard();
        }
        Ok(id)
    }

    fn keys(&self) -> MutexGuard<'_, Option<PathBuf>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn close(&self) {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        current.closed = true;
        if let Some(session) = current.session.take() {
            session.discard();
        }
    }
}

fn open(app: &AppHandle, state: &App, path: &Path) -> Reply<u64> {
    let window = Arc::new(Window(app.clone()));
    state.replace(|id| Session::open(id, path, window))
}

#[tauri::command(async)]
fn open_capture(app: AppHandle, state: State<'_, App>, path: PathBuf) -> Reply<u64> {
    open(&app, &state, &path)
}

#[tauri::command(async)]
fn open_sample(app: AppHandle, state: State<'_, App>) -> Reply<u64> {
    let path = app.path().resolve("sample.pcap", BaseDirectory::Resource);
    open(&app, &state, &path.map_err(|e| AppError::new("open", e))?)
}

fn language(code: &str) -> Lang {
    Lang::from_code(code).unwrap_or_default()
}

#[tauri::command(async)]
fn rows(state: State<'_, App>, start: usize, count: usize, lang: &str) -> Reply<Vec<Row>> {
    state.session()?.rows(start, count, language(lang))
}

#[tauri::command(async)]
fn packet(state: State<'_, App>, number: u64, lang: &str) -> Reply<PacketDetail> {
    state.session()?.packet(number, language(lang))
}

#[tauri::command(async)]
fn locate(state: State<'_, App>, number: u64) -> Reply<usize> {
    Ok(state.session()?.locate(number))
}

#[tauri::command(async)]
fn set_filter(state: State<'_, App>, query: Query) -> Reply<u64> {
    state.session()?.set_filter(query)
}

#[tauri::command(async)]
fn suggest(state: State<'_, App>, prefix: &str) -> Reply<Vec<Suggestion>> {
    let found = state.session()?.suggest(prefix).into_iter();
    Ok(found.map(|s| Suggestion { name: s.name, label: s.label }).collect())
}

#[tauri::command(async)]
fn timeline(state: State<'_, App>, buckets: usize) -> Reply<Timeline> {
    Ok(state.session()?.timeline(buckets))
}

#[tauri::command(async)]
fn packet_at(state: State<'_, App>, position: f64) -> Reply<u64> {
    Ok(state.session()?.packet_at(position))
}

#[tauri::command(async)]
fn conversations(state: State<'_, App>) -> Reply<Conversations> {
    Ok(state.session()?.conversations())
}

#[tauri::command(async)]
fn stream(state: State<'_, App>, id: u32) -> Reply<Stream> {
    let path = state.keys().clone();
    // Read each time: the browser adds keys while it runs.
    let keys = path.as_deref().map(session::key_log).transpose()?;
    state.session()?.stream(id, keys.as_ref())
}

/// Asks for a key file. Returns its name, or nothing if the user gave up.
#[tauri::command(async)]
fn choose_keys(app: AppHandle, state: State<'_, App>) -> Reply<Option<String>> {
    let Some(path) = app.dialog().file().blocking_pick_file() else { return Ok(None) };
    let path = path.into_path().map_err(|e| AppError::new("keys", e))?;
    if session::key_log(&path)?.is_empty() {
        return Err(AppError::new("keys", "no key in this file"));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    *state.keys() = Some(path);
    Ok(Some(name))
}

#[tauri::command(async)]
fn forget_keys(state: State<'_, App>) {
    *state.keys() = None;
}

#[tauri::command(async)]
fn save_capture(app: AppHandle, state: State<'_, App>, filtered: bool) -> Reply<Option<Saved>> {
    let session = state.session()?;
    // The dialog is opened here: the page never chooses where a file is written.
    let dialog = app.dialog().file().add_filter("pcapng", &["pcapng"]);
    let Some(target) = dialog.set_file_name("capture.pcapng").blocking_save_file() else {
        return Ok(None);
    };
    let target = target.into_path().map_err(|e| AppError::new("save", e))?;
    session.save(&target, filtered).map(Some)
}

#[tauri::command(async)]
fn interfaces() -> Reply<Vec<Interface>> {
    let found = octetry_capture::interfaces().map_err(|e| {
        let missing = cfg!(windows) && matches!(e, octetry_capture::CaptureError::Unavailable(_));
        AppError::new(if missing { "npcap" } else { "capture" }, e)
    })?;
    let route = internet_address();
    let interface = |i: octetry_capture::Interface| Interface {
        internet: route.is_some_and(|address| i.addresses.contains(&address)),
        label: i.description.unwrap_or_else(|| i.name.clone()),
        name: i.name,
        addresses: i.addresses.iter().map(ToString::to_string).collect(),
        loopback: i.flags.loopback,
        up: i.flags.up,
    };
    let mut found: Vec<_> = found.into_iter().map(interface).collect();
    // The useful ones first: a computer can list a dozen virtual adapters.
    found.sort_by_key(|i| (!i.internet, i.loopback, !i.up, i.addresses.is_empty()));
    Ok(found)
}

/// Local address used to reach the internet. Connecting a UDP socket sends nothing: the
/// system only picks a route. The destination is reserved for documentation (RFC 5737).
fn internet_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    socket.local_addr().ok().map(|address| address.ip())
}

/// Opens the download page of Npcap in the browser. The address is fixed: the page cannot
/// choose what is opened.
#[tauri::command(async)]
fn npcap_page() -> Reply<()> {
    std::process::Command::new("explorer.exe")
        .arg("https://npcap.com/#download")
        .spawn()
        .map(drop)
        .map_err(|e| AppError::new("browser", e))
}

#[tauri::command(async)]
fn start_capture(app: AppHandle, state: State<'_, App>, name: &str, filter: &str) -> Reply<u64> {
    let window = Arc::new(Window(app));
    let known = octetry_capture::interfaces().unwrap_or_default();
    let interface = known.into_iter().find(|interface| interface.name == name);
    let (label, addresses) = interface
        .map_or_else(Default::default, |interface| (interface.description, interface.addresses));
    let label = label.unwrap_or_else(|| name.to_owned());
    state.replace(|id| Session::capture(id, name, &label, addresses, filter, window))
}

#[tauri::command(async)]
fn stop_capture(state: State<'_, App>) -> Reply<()> {
    state.session()?.stop();
    Ok(())
}

fn main() -> ExitCode {
    if let Some(code) = session::run_if_asked() {
        return code;
    }
    session::sweep();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(App::default())
        .manage(updates::Updates::default())
        .invoke_handler(tauri::generate_handler![
            open_capture,
            open_sample,
            rows,
            packet,
            locate,
            set_filter,
            suggest,
            timeline,
            packet_at,
            conversations,
            stream,
            choose_keys,
            forget_keys,
            save_capture,
            interfaces,
            npcap_page,
            start_capture,
            stop_capture,
            updates::check_update,
            updates::download_update,
            updates::install_update,
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|handle, event| {
            if let RunEvent::Exit = event {
                handle.state::<App>().close();
            }
        }),
        Err(error) => {
            eprintln!("octetry cannot start: {error}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
