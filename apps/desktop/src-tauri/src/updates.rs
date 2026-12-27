//! Finds, downloads and installs a newer version of the application.
//!
//! Only GitHub is contacted, and nothing about the user or their captures is sent. A file is
//! installed only if it was signed with the key of the project.

use crate::{App, Reply, dto::AppError};
use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager, State, utils::platform::bundle_type};
use tauri_plugin_updater::{Update, UpdaterExt};

/// The newer version, and its verified installer once it is downloaded.
#[derive(Default)]
pub struct Updates(Mutex<Option<(Update, Vec<u8>)>>);

impl Updates {
    fn set(&self, found: Option<(Update, Vec<u8>)>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = found;
    }

    fn get(&self) -> Reply<(Update, Vec<u8>)> {
        let found = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        found.clone().ok_or_else(|| error("no newer version is known"))
    }
}

fn error(cause: impl ToString) -> AppError {
    AppError::new("update", cause)
}

/// The newer version, if there is one.
#[tauri::command]
pub async fn check_update(app: AppHandle, state: State<'_, Updates>) -> Reply<Option<String>> {
    // Built from the sources: there is no installed application to replace.
    if bundle_type().is_none() {
        return Ok(None);
    }
    let closing = app.clone();
    let updater = app
        .updater_builder()
        .timeout(Duration::from_secs(20))
        // Windows ends the process without the usual events: temporary files are removed here.
        .on_before_exit(move || closing.state::<App>().close())
        .build()
        .map_err(error)?;
    let found = updater.check().await.map_err(error)?;
    let version = found.as_ref().map(|update| update.version.clone());
    state.set(found.map(|update| (update, Vec::new())));
    Ok(version)
}

/// Downloads the newer version, and checks its signature.
#[tauri::command]
pub async fn download_update(app: AppHandle, state: State<'_, Updates>) -> Reply<()> {
    let (update, _) = state.get()?;
    let (mut read, mut told) = (0, 0);
    let progress = |length: usize, total: Option<u64>| {
        read += length as u64;
        let percent = total.filter(|total| *total > 0).map_or(0, |total| read * 100 / total);
        if percent != told {
            told = percent;
            // Emitting only fails while the window is closing.
            let _ = app.emit("update", percent);
        }
    };
    let file = update.download(progress, || {}).await.map_err(error)?;
    state.set(Some((update, file)));
    Ok(())
}

/// Replaces the application, and starts the new one.
#[tauri::command(async)]
pub fn install_update(app: AppHandle, state: State<'_, Updates>) -> Reply<()> {
    let (update, file) = state.get()?;
    if file.is_empty() {
        return Err(error("the newer version is not downloaded"));
    }
    install(&update, &file)?;
    app.request_restart();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn install(update: &Update, file: &[u8]) -> Reply<()> {
    update.install(file).map_err(error)
}

/// The library falls back on asking for the password itself. octetry must never see it.
#[cfg(target_os = "linux")]
fn install(update: &Update, file: &[u8]) -> Reply<()> {
    if bundle_type() != Some(tauri::utils::config::BundleType::Deb) {
        return update.install(file).map_err(error);
    }
    let folder = tempfile::tempdir().map_err(error)?;
    let package = folder.path().join("octetry.deb");
    std::fs::write(&package, file).map_err(error)?;
    let status = std::process::Command::new("pkexec")
        .args(["--disable-internal-agent", "dpkg", "-i"])
        .arg(&package)
        .status()
        .map_err(error)?;
    match status.code() {
        Some(0) => Ok(()),
        Some(126) => Err(AppError::new("cancelled", "the password was not given")),
        _ => Err(error(format!("the package was not installed ({status})"))),
    }
}
