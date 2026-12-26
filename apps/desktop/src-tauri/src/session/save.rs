//! Exports packets to a new file.

use super::{Session, lock, wide};
use crate::{
    dto::{AppError, Saved},
    source::ReadAhead,
};
use octetry_capfile::PcapngWriter;
use std::{
    fmt::Display,
    fs::{self, File},
    io::BufWriter,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

impl Session {
    /// Writes the packets of the current view, or all of them, to a new pcapng file.
    pub fn save(&self, target: &Path, filtered: bool) -> Result<Saved, AppError> {
        let failed = |error: &dyn Display| AppError::new("save", error);
        if let (Ok(a), Ok(b)) = (fs::canonicalize(target), fs::canonicalize(&self.path))
            && a == b
        {
            return Err(AppError::new("save", "choose another name than the open capture"));
        }
        let refused = |reason: &str| Err(AppError::new("save", reason));
        let Ok(_saving) = self.saving.try_lock() else {
            return refused("another export is still being written");
        };
        // An incomplete export must never look like a complete one.
        let (positions, everything): (Vec<u32>, bool) = {
            let filter = lock(&self.filter);
            let data = self.data();
            if !data.finished && self.live.is_none() {
                return refused("the capture is still being read, try again when it is complete");
            }
            match &*filter {
                Some(filter) if filtered && filter.error.is_some() => {
                    return refused("the filter is not valid");
                }
                Some(filter) if filtered && data.finished && filter.scanned < data.index.len() => {
                    return refused("the filter is still running, try again when it is complete");
                }
                Some(filter) if filtered => (filter.matches.clone(), false),
                _ => {
                    let end = u32::try_from(data.index.len()).unwrap_or(u32::MAX);
                    ((0..end).collect(), data.finished)
                }
            }
        };
        // Written aside, then renamed: a failure never leaves half a file under the final name.
        let mut partial = target.as_os_str().to_owned();
        partial.push(format!(".{}.part", std::process::id()));
        let partial = PathBuf::from(partial);
        let file = File::create_new(&partial).map_err(|e| failed(&e))?;
        let write = || -> Result<Saved, AppError> {
            let mut writer = PcapngWriter::new(BufWriter::new(file)).map_err(|e| failed(&e))?;
            let mut source = self.source(ReadAhead::sequential)?;
            let mut buffer = Vec::new();
            let mut count = 0;
            for position in positions {
                let Some((packet, ..)) = self.read(&mut source, wide(position), &mut buffer)?
                else {
                    break;
                };
                writer.write_packet(packet).map_err(|e| failed(&e))?;
                count += 1;
            }
            writer.flush().map_err(|e| failed(&e))?;
            let clamped = writer.clamped();
            drop(writer);
            fs::rename(&partial, target).map_err(|e| failed(&e))?;
            Ok(Saved { packets: count, clamped })
        };
        let result = write();
        if result.is_err() {
            let _ = fs::remove_file(&partial);
        } else if everything {
            self.saved.store(true, Ordering::Release);
            self.listener.status(self.status());
        }
        result
    }
}
