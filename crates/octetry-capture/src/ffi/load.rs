//! Finds and loads the capture library.

use super::{Api, ErrorBuffer, sys::SUPPORTED};
use crate::{CaptureError, Unavailable};
use libloading::Library;
use std::{
    ffi::{c_char, c_int, c_uint},
    mem::ManuallyDrop,
    path::{Path, PathBuf},
    sync::OnceLock,
};

const CHAR_ENC_UTF_8: c_uint = 1;

impl Api {
    /// The library, loaded on the first success.
    pub(crate) fn get() -> Result<Self, CaptureError> {
        static LOADED: OnceLock<Api> = OnceLock::new();
        if let Some(api) = LOADED.get() {
            return Ok(*api);
        }
        let api = load().map_err(|problem| Unavailable { problem })?;
        Ok(*LOADED.get_or_init(|| api))
    }
}

fn load() -> Result<Api, String> {
    if !SUPPORTED {
        return Err("this platform is not supported".into());
    }
    first_usable(&candidates()?)
}

/// Loads the first candidate that works, or explains why none does.
fn first_usable(candidates: &[PathBuf]) -> Result<Api, String> {
    let mut problems = Vec::new();
    for path in candidates {
        if path.is_absolute() && cfg!(windows) && !path.exists() {
            problems.push(format!("Npcap is not installed ({} not found)", path.display()));
            continue;
        }
        let library = match open(path) {
            // Never unloaded: `Api` copies its functions out, and exit handlers may remain.
            Ok(library) => ManuallyDrop::new(library),
            Err(error) => {
                problems.push(format!("cannot load {}: {error}", path.display()));
                continue;
            }
        };
        // SAFETY: `open` was given the name of a pcap library.
        match unsafe { resolve(&library) } {
            Ok(api) => return Ok(api),
            Err(error) => problems.push(format!("{} is not usable: {error}", path.display())),
        }
    }
    Err(problems.join("; "))
}

/// # Safety
/// `library` implements the pcap API: the signatures cannot be checked.
unsafe fn resolve(library: &Library) -> Result<Api, libloading::Error> {
    macro_rules! symbol {
        ($name:literal) => {
            // SAFETY: the field that receives it has the signature given by pcap(3).
            *unsafe { library.get($name) }?
        };
    }
    let api = Api {
        findalldevs: symbol!("pcap_findalldevs"),
        freealldevs: symbol!("pcap_freealldevs"),
        create: symbol!("pcap_create"),
        set_snaplen: symbol!("pcap_set_snaplen"),
        set_promisc: symbol!("pcap_set_promisc"),
        set_timeout: symbol!("pcap_set_timeout"),
        set_buffer_size: symbol!("pcap_set_buffer_size"),
        activate: symbol!("pcap_activate"),
        setnonblock: symbol!("pcap_setnonblock"),
        datalink: symbol!("pcap_datalink"),
        compile: symbol!("pcap_compile"),
        setfilter: symbol!("pcap_setfilter"),
        freecode: symbol!("pcap_freecode"),
        next_ex: symbol!("pcap_next_ex"),
        stats: symbol!("pcap_stats"),
        geterr: symbol!("pcap_geterr"),
        statustostr: symbol!("pcap_statustostr"),
        close: symbol!("pcap_close"),
        // SAFETY: as above.
        set_tstamp_precision: unsafe { library.get("pcap_set_tstamp_precision") }.ok().map(|f| *f),
        // SAFETY: as above.
        get_tstamp_precision: unsafe { library.get("pcap_get_tstamp_precision") }.ok().map(|f| *f),
    };
    // Since libpcap 1.10. Without it, Windows messages come in the local code page.
    // SAFETY: signature given by pcap_init(3).
    let init =
        unsafe { library.get::<unsafe extern "C" fn(c_uint, *mut c_char) -> c_int>("pcap_init") };
    if let Ok(init) = init {
        let mut error = ErrorBuffer::new();
        // A refusal only affects how texts are encoded.
        // SAFETY: the buffer has PCAP_ERRBUF_SIZE bytes.
        unsafe { init(CHAR_ENC_UTF_8, error.as_mut_ptr()) };
    }
    Ok(api)
}

/// The full path of Npcap in the system directory, as told by Windows and not by the environment.
#[cfg(windows)]
fn candidates() -> Result<Vec<PathBuf>, String> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: c_uint) -> c_uint;
    }
    let mut buffer = [0_u16; 260];
    // SAFETY: the buffer is valid for writes, and `size` is its length in characters.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), 260) };
    // Zero is a failure, and a length beyond the buffer means that it was too small.
    let system = usize::try_from(len).ok().filter(|len| *len > 0).and_then(|len| buffer.get(..len));
    let system = system.ok_or("the Windows system directory cannot be determined")?;
    Ok(vec![PathBuf::from(OsString::from_wide(system)).join("Npcap").join("wpcap.dll")])
}

#[cfg(not(windows))]
fn candidates() -> Result<Vec<PathBuf>, String> {
    let names = if cfg!(target_os = "macos") {
        ["/usr/lib/libpcap.A.dylib", "/usr/lib/libpcap.dylib"]
    } else {
        // Debian and its derivatives use the second name.
        ["libpcap.so.1", "libpcap.so.0.8"]
    };
    Ok(names.map(PathBuf::from).to_vec())
}

/// Loads a DLL and its dependencies (Packet.dll) from its own directory or System32 only: neither
/// the current directory, nor the application's, nor `PATH` is searched.
#[cfg(windows)]
fn open(path: &Path) -> Result<Library, libloading::Error> {
    use libloading::os::windows::{
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library as WindowsLibrary,
    };
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // SAFETY: `path` is absolute and in a directory that only administrators can write to. The
    // library is never unloaded, so its termination routines run only at exit.
    unsafe { WindowsLibrary::load_with_flags(path, flags) }.map(Into::into)
}

#[cfg(not(windows))]
fn open(path: &Path) -> Result<Library, libloading::Error> {
    // SAFETY: the system's libpcap, found by the dynamic linker. It is never unloaded.
    unsafe { Library::new(path) }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn npcap_is_looked_up_by_full_path_in_the_system_directory() {
        let candidates = candidates().unwrap();
        let [path] = candidates.as_slice() else { panic!("one candidate expected") };
        assert!(path.is_absolute());
        let text = path.to_string_lossy().to_ascii_lowercase();
        assert!(text.ends_with(r"\system32\npcap\wpcap.dll"), "{text}");
    }

    #[test]
    fn a_missing_file_is_reported_as_not_installed() {
        let path = std::env::temp_dir().join("octetry-no-such-directory").join("wpcap.dll");
        let problem = first_usable(&[path]).unwrap_err();
        assert!(problem.starts_with("Npcap is not installed ("), "{problem}");
    }

    #[test]
    fn a_real_dll_without_the_pcap_functions_is_refused() {
        let system = candidates().unwrap().remove(0);
        let version = system.parent().unwrap().parent().unwrap().join("version.dll");
        let problem = first_usable(&[version]).unwrap_err();
        assert!(problem.contains("version.dll is not usable"), "{problem}");
    }

    #[test]
    fn a_file_that_is_not_a_dll_is_refused() {
        let path = std::env::current_dir().unwrap().join("Cargo.toml");
        let problem = first_usable(&[path]).unwrap_err();
        assert!(problem.starts_with("cannot load "), "{problem}");
    }
}
