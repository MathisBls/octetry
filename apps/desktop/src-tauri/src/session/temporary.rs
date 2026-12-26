//! Private folder of a live capture. It holds raw traffic: nobody else may read it, and it must
//! not outlive the application.

use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "octetry-live-";
const LOCK: &str = "lock";
const CAPTURE: &str = "capture.pcapng";
/// A younger folder may belong to an instance that has not locked it yet.
const SWEEP_AFTER: Duration = Duration::from_secs(60);

pub(super) struct Temporary {
    folder: PathBuf,
    /// Held while the capture is in use: it tells other instances not to sweep the folder.
    _lock: File,
}

impl Temporary {
    pub(super) fn new() -> io::Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let name = format!("{PREFIX}{}-{nanos}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        create_private(&folder)?;
        let lock = File::create_new(folder.join(LOCK))?;
        lock.lock()?;
        Ok(Self { folder, _lock: lock })
    }

    pub(super) fn capture(&self) -> PathBuf {
        self.folder.join(CAPTURE)
    }

    /// Deletes the capture, even while it is being read. The rest goes with the next sweep if
    /// the system refuses to delete it now.
    pub(super) fn remove(&self) {
        let _ = fs::remove_file(self.capture());
        let _ = fs::remove_file(self.folder.join(LOCK));
        let _ = fs::remove_dir(&self.folder);
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Fails if the folder exists: someone else could have prepared it.
fn create_private(folder: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), expect(unused_mut, reason = "only changed on Unix"))]
    let mut builder = fs::DirBuilder::new();
    // On Windows the temporary folder is already private to the user.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder)
}

/// Deletes what a crash left behind.
pub fn sweep() {
    sweep_in(&std::env::temp_dir(), SWEEP_AFTER);
}

fn sweep_in(parent: &Path, after: Duration) {
    let Ok(entries) = fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        let named = entry.file_name().to_str().is_some_and(|name| name.starts_with(PREFIX));
        // Links are not followed.
        if !named || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let folder = entry.path();
        let lock = folder.join(LOCK);
        let old = fs::metadata(&lock)
            .and_then(|meta| meta.modified())
            .is_ok_and(|time| time.elapsed().is_ok_and(|age| age >= after));
        let free = || File::open(&lock).is_ok_and(|file| file.try_lock().is_ok());
        if old && free() {
            for name in [CAPTURE, LOCK] {
                let _ = fs::remove_file(folder.join(name));
            }
            let _ = fs::remove_dir(&folder);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]
    use super::*;

    #[test]
    fn only_abandoned_captures_are_swept() {
        let parent = std::env::temp_dir().join(format!("octetry-sweep-{}", std::process::id()));
        fs::create_dir(&parent).unwrap();
        let folder = |name: &str| {
            let folder = parent.join(format!("{PREFIX}{name}"));
            create_private(&folder).unwrap();
            fs::write(folder.join(CAPTURE), b"traffic").unwrap();
            let lock = File::create_new(folder.join(LOCK)).unwrap();
            (folder, lock)
        };
        let (used, held) = folder("used");
        held.lock().unwrap();
        let (abandoned, _) = folder("abandoned");
        let other = parent.join("something-else");
        fs::create_dir(&other).unwrap();

        sweep_in(&parent, SWEEP_AFTER);
        assert!(abandoned.exists(), "too young");
        sweep_in(&parent, Duration::ZERO);
        assert!(!abandoned.exists() && used.exists() && other.exists());
        drop(held);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_capture_is_deleted_while_it_is_read() {
        let temporary = Temporary::new().unwrap();
        let path = temporary.capture();
        fs::write(&path, b"traffic").unwrap();
        let reader = File::open(&path).unwrap();
        temporary.remove();
        assert!(!path.exists());
        drop(reader);
    }
}
