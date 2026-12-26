//! C types and function signatures.

use std::ffi::{c_char, c_int, c_uint};

/// Opaque `pcap_t`.
#[repr(C)]
pub(super) struct PcapT {
    _opaque: [u8; 0],
}

/// `long` is 32 bits wide on Windows, where the library uses the Winsock `timeval`.
#[cfg(windows)]
type Seconds = i32;
#[cfg(not(windows))]
type Seconds = i64;

/// macOS has a 32-bit `suseconds_t`, followed by padding.
#[cfg(any(windows, target_os = "macos"))]
type Fraction = i32;
#[cfg(not(any(windows, target_os = "macos")))]
type Fraction = i64;

/// Platforms whose layouts are described here. 32-bit Unix is left out: the width of `time_t`
/// there depends on how the library was built.
pub(super) const SUPPORTED: bool = cfg!(windows)
    || cfg!(all(target_pointer_width = "64", any(target_os = "linux", target_os = "macos")));

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Timeval {
    pub(super) secs: Seconds,
    /// Microseconds, or nanoseconds if that precision was obtained.
    pub(super) fraction: Fraction,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct PcapPkthdr {
    pub(super) ts: Timeval,
    pub(super) caplen: u32,
    pub(super) len: u32,
}

const _: () = {
    let timeval = if cfg!(windows) { 8 } else { 16 };
    assert!(!SUPPORTED || size_of::<Timeval>() == timeval);
    assert!(!SUPPORTED || size_of::<PcapPkthdr>() == timeval + 8);
};

#[repr(C)]
pub(super) struct PcapIf {
    pub(super) next: *mut PcapIf,
    pub(super) name: *mut c_char,
    pub(super) description: *mut c_char,
    pub(super) addresses: *mut PcapAddr,
    pub(super) flags: c_uint,
}

/// The socket addresses are read by offset: see [`SockaddrLayout`].
#[repr(C)]
pub(super) struct PcapAddr {
    pub(super) next: *mut PcapAddr,
    pub(super) addr: *const u8,
    pub(super) netmask: *const u8,
    pub(super) broadaddr: *const u8,
    pub(super) dstaddr: *const u8,
}

/// The last three fields exist only on Windows. Elsewhere the library leaves them untouched.
#[repr(C)]
#[derive(Default)]
pub(super) struct PcapStat {
    pub(super) received: c_uint,
    pub(super) dropped: c_uint,
    pub(super) interface_dropped: c_uint,
    pub(super) windows_only: [c_uint; 3],
}

#[repr(C)]
pub(super) struct BpfProgram {
    pub(super) len: c_uint,
    pub(super) instructions: *mut BpfInstruction,
}

/// Opaque: only the library reads it.
#[repr(C)]
pub(super) struct BpfInstruction {
    _opaque: [u8; 0],
}

/// Where a socket address keeps its family, and the values it takes.
#[derive(Clone, Copy)]
pub(super) struct SockaddrLayout {
    /// A length byte precedes a one-byte family; otherwise the family is a native `u16`.
    has_length: bool,
    pub(super) inet: u16,
    pub(super) inet6: u16,
}

#[allow(dead_code, reason = "one is used per platform, all are tested everywhere")]
impl SockaddrLayout {
    pub(super) const WINDOWS: Self = Self { has_length: false, inet: 2, inet6: 23 };
    pub(super) const LINUX: Self = Self { has_length: false, inet: 2, inet6: 10 };
    pub(super) const MACOS: Self = Self { has_length: true, inet: 2, inet6: 30 };
    pub(super) const PLATFORM: Self = if cfg!(windows) {
        Self::WINDOWS
    } else if cfg!(target_os = "macos") {
        Self::MACOS
    } else {
        Self::LINUX
    };

    pub(super) fn family(self, head: [u8; 2]) -> u16 {
        if self.has_length { u16::from(head[1]) } else { u16::from_ne_bytes(head) }
    }
}

/// Functions of the capture library. The library is never unloaded, so they stay valid.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Api {
    pub(super) findalldevs: unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int,
    pub(super) freealldevs: unsafe extern "C" fn(*mut PcapIf),
    pub(super) create: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut PcapT,
    pub(super) set_snaplen: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    pub(super) set_promisc: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    pub(super) set_timeout: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    pub(super) set_buffer_size: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    pub(super) activate: unsafe extern "C" fn(*mut PcapT) -> c_int,
    pub(super) setnonblock: unsafe extern "C" fn(*mut PcapT, c_int, *mut c_char) -> c_int,
    pub(super) datalink: unsafe extern "C" fn(*mut PcapT) -> c_int,
    pub(super) compile:
        unsafe extern "C" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, c_uint) -> c_int,
    pub(super) setfilter: unsafe extern "C" fn(*mut PcapT, *mut BpfProgram) -> c_int,
    pub(super) freecode: unsafe extern "C" fn(*mut BpfProgram),
    pub(super) next_ex:
        unsafe extern "C" fn(*mut PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int,
    pub(super) stats: unsafe extern "C" fn(*mut PcapT, *mut PcapStat) -> c_int,
    pub(super) geterr: unsafe extern "C" fn(*mut PcapT) -> *mut c_char,
    pub(super) statustostr: unsafe extern "C" fn(c_int) -> *const c_char,
    pub(super) close: unsafe extern "C" fn(*mut PcapT),
    /// Since libpcap 1.5.
    pub(super) set_tstamp_precision: Option<unsafe extern "C" fn(*mut PcapT, c_int) -> c_int>,
    pub(super) get_tstamp_precision: Option<unsafe extern "C" fn(*mut PcapT) -> c_int>,
}
