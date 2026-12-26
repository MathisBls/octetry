//! File access: read-ahead for scans, and a view of a file that is still being written.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const WINDOW: usize = 1 << 20;

/// Seekable reader that keeps the last megabyte. `BufReader` drops its buffer on every
/// absolute seek, which would cost one system call per packet when scanning a file.
pub struct ReadAhead {
    file: File,
    buffer: Vec<u8>,
    /// File offset of `buffer`.
    start: u64,
    position: u64,
    window: usize,
}

impl ReadAhead {
    /// For a scan in file order.
    pub fn sequential(path: &Path) -> io::Result<Self> {
        Self::with_window(path, WINDOW)
    }
    /// For a handful of packets.
    pub fn random(path: &Path) -> io::Result<Self> {
        Self::with_window(path, 64 << 10)
    }
    fn with_window(path: &Path, window: usize) -> io::Result<Self> {
        Ok(Self { file: File::open(path)?, buffer: Vec::new(), start: 0, position: 0, window })
    }
    fn buffered(&self) -> Option<&[u8]> {
        let skip = usize::try_from(self.position.checked_sub(self.start)?).ok()?;
        self.buffer.get(skip..).filter(|rest| !rest.is_empty())
    }
}

impl Read for ReadAhead {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        if self.buffered().is_none() {
            self.file.seek(SeekFrom::Start(self.position))?;
            self.start = self.position;
            self.buffer.clear();
            let window = self.window as u64;
            Read::by_ref(&mut self.file).take(window).read_to_end(&mut self.buffer)?;
        }
        let Some(mut rest) = self.buffered() else { return Ok(0) };
        let read = rest.read(target)?;
        self.position += read as u64;
        Ok(read)
    }
}

impl Seek for ReadAhead {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => self.file.metadata()?.len().checked_add_signed(delta),
        };
        self.position = target.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

/// Reads a file while another thread appends to it: the end of the file is only the end
/// once the writer says it is done.
pub struct Tail {
    file: File,
    written: Arc<AtomicBool>,
}

impl Tail {
    pub fn new(path: &Path, written: Arc<AtomicBool>) -> io::Result<Self> {
        Ok(Self { file: File::open(path)?, written })
    }
}

impl Read for Tail {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        loop {
            // Checked before reading: bytes written before the flag must not be missed.
            let last = self.written.load(Ordering::Acquire);
            let read = self.file.read(target)?;
            if read > 0 || last {
                return Ok(read);
            }
            thread::sleep(Duration::from_millis(30));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn read_ahead_matches_the_file() {
        let path = std::env::temp_dir().join(format!("octetry-ahead-{}", std::process::id()));
        let content: Vec<u8> = (0..200_000_u32).flat_map(u32::to_le_bytes).collect();
        std::fs::write(&path, &content).unwrap();
        let mut reader = ReadAhead::random(&path).unwrap();
        for offset in [0, 10, 65_530, 65_536, 3, 799_990, 400_000] {
            reader.seek(SeekFrom::Start(offset)).unwrap();
            let mut found = vec![0; 10];
            reader.read_exact(&mut found).unwrap();
            let from = usize::try_from(offset).unwrap();
            assert_eq!(found, content[from..from + 10]);
        }
        reader.seek(SeekFrom::Start(900_000)).unwrap();
        assert_eq!(reader.read(&mut [0; 4]).unwrap(), 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tail_waits_for_the_writer() {
        let path = std::env::temp_dir().join(format!("octetry-tail-{}", std::process::id()));
        let mut file = File::create(&path).unwrap();
        let written = Arc::new(AtomicBool::new(false));
        let mut tail = Tail::new(&path, written.clone()).unwrap();
        let reader = thread::spawn(move || {
            let mut all = Vec::new();
            tail.read_to_end(&mut all).unwrap();
            all
        });
        for part in [b"one", b"two"] {
            file.write_all(part).unwrap();
            thread::sleep(Duration::from_millis(50));
        }
        written.store(true, Ordering::Release);
        assert_eq!(reader.join().unwrap(), b"onetwo");
        std::fs::remove_file(path).unwrap();
    }
}
