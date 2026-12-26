//! A stand-in for the C library: same signatures, memory handed out the same way, and a journal
//! of what was called. Each test runs in its own thread, hence the thread-local script.

use super::sys::*;
use std::{
    cell::RefCell,
    collections::VecDeque,
    ffi::{CStr, CString, c_char, c_int, c_uint},
    ptr,
    sync::{Arc, Mutex},
};

/// One result of `pcap_next_ex`.
#[derive(Clone)]
pub(crate) enum Read {
    Packet {
        secs: i32,
        fraction: i32,
        data: Vec<u8>,
        len: u32,
    },
    /// Announces a captured length above the snapshot length asked for.
    Oversized {
        data: Vec<u8>,
    },
    NoPointers,
    Status(c_int),
}

pub(crate) struct FakeDevice {
    pub(crate) name: Option<&'static str>,
    pub(crate) description: Option<&'static str>,
    pub(crate) flags: u32,
    /// Raw socket addresses; `None` is a null pointer.
    pub(crate) addresses: Vec<Option<Vec<u8>>>,
}

pub(crate) struct Script {
    pub(crate) list_error: Option<&'static str>,
    pub(crate) devices: Vec<FakeDevice>,
    pub(crate) create_error: Option<&'static str>,
    pub(crate) activate: c_int,
    pub(crate) message: &'static str,
    pub(crate) datalink: c_int,
    pub(crate) nanos: bool,
    pub(crate) setfilter: c_int,
    pub(crate) stats: c_int,
    pub(crate) reads: VecDeque<Read>,
    pub(crate) journal: Journal,
}

/// Calls made, readable from the test while a handle is open or closed.
#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<Mutex<Vec<String>>>);

impl Journal {
    fn add(&self, call: impl Into<String>) {
        self.0.lock().unwrap().push(call.into());
    }
    pub(crate) fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
    pub(crate) fn count(&self, call: &str) -> usize {
        self.calls().iter().filter(|c| *c == call).count()
    }
}

impl Default for Script {
    fn default() -> Self {
        Self {
            list_error: None,
            devices: Vec::new(),
            create_error: None,
            activate: 0,
            message: "",
            datalink: 1,
            nanos: false,
            setfilter: 0,
            stats: 0,
            reads: VecDeque::new(),
            journal: Journal::default(),
        }
    }
}

thread_local! {
    static SCRIPT: RefCell<Script> = RefCell::default();
}

/// Installs the script of this test and returns the functions that play it.
pub(crate) fn api(script: Script) -> Api {
    SCRIPT.with_borrow_mut(|current| *current = script);
    Api {
        findalldevs,
        freealldevs,
        create,
        set_snaplen,
        set_promisc,
        set_timeout,
        set_buffer_size,
        activate,
        setnonblock,
        datalink,
        compile,
        setfilter,
        freecode,
        next_ex,
        stats,
        geterr,
        statustostr,
        close,
        set_tstamp_precision: Some(set_tstamp_precision),
        get_tstamp_precision: Some(get_tstamp_precision),
    }
}

/// The same library before the optional functions existed.
pub(crate) fn old_api(script: Script) -> Api {
    Api { set_tstamp_precision: None, get_tstamp_precision: None, ..api(script) }
}

/// What a `pcap_t` points to here. The packet is reallocated on each read, so that a stale
/// borrow would be a use after free.
struct FakeHandle {
    script: Script,
    message: CString,
    header: Option<Box<PcapPkthdr>>,
    data: Vec<u8>,
}

/// # Safety
/// `raw` comes from `create` and is not closed.
unsafe fn handle<'a>(raw: *mut PcapT) -> &'a mut FakeHandle {
    // SAFETY: see above; the code under test never makes overlapping calls on a handle.
    unsafe { &mut *raw.cast::<FakeHandle>() }
}

/// # Safety
/// `target` is valid for the 256 bytes of an error buffer.
unsafe fn write_message(target: *mut c_char, text: &str) {
    let text = CString::new(text).unwrap();
    let bytes = text.as_bytes_with_nul();
    assert!(bytes.len() <= 256);
    // SAFETY: the length was just checked.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), target.cast(), bytes.len()) };
}

fn raw_text(text: Option<&str>) -> *mut c_char {
    text.map_or(ptr::null_mut(), |text| CString::new(text).unwrap().into_raw())
}

unsafe extern "C" fn findalldevs(first: *mut *mut PcapIf, error: *mut c_char) -> c_int {
    SCRIPT.with_borrow(|script| {
        if let Some(text) = script.list_error {
            // SAFETY: `error` is an error buffer.
            unsafe { write_message(error, text) };
            return -1;
        }
        let mut next = ptr::null_mut();
        for device in script.devices.iter().rev() {
            let mut addresses = ptr::null_mut();
            for address in device.addresses.iter().rev() {
                let addr = address.as_ref().map_or(ptr::null(), |bytes| {
                    // Fixed size, so that `freealldevs` knows it.
                    let mut storage = Box::new([0_u8; 32]);
                    storage[..bytes.len()].copy_from_slice(bytes);
                    Box::into_raw(storage).cast_const().cast()
                });
                addresses = Box::into_raw(Box::new(PcapAddr {
                    next: addresses,
                    addr,
                    netmask: ptr::null(),
                    broadaddr: ptr::null(),
                    dstaddr: ptr::null(),
                }));
            }
            next = Box::into_raw(Box::new(PcapIf {
                next,
                name: raw_text(device.name),
                description: raw_text(device.description),
                addresses,
                flags: device.flags,
            }));
        }
        // SAFETY: `first` is valid for writes.
        unsafe { *first = next };
        0
    })
}

unsafe extern "C" fn freealldevs(mut device: *mut PcapIf) {
    SCRIPT.with_borrow(|script| script.journal.add("freealldevs"));
    // SAFETY: everything was allocated by `findalldevs` with the matching types.
    unsafe {
        while !device.is_null() {
            let node = Box::from_raw(device);
            for text in [node.name, node.description] {
                if !text.is_null() {
                    drop(CString::from_raw(text));
                }
            }
            let mut address = node.addresses;
            while !address.is_null() {
                let node = Box::from_raw(address);
                if !node.addr.is_null() {
                    drop(Box::from_raw(node.addr.cast_mut().cast::<[u8; 32]>()));
                }
                address = node.next;
            }
            device = node.next;
        }
    }
}

unsafe extern "C" fn create(name: *const c_char, error: *mut c_char) -> *mut PcapT {
    let script = SCRIPT.take();
    if let Some(text) = script.create_error {
        // SAFETY: `error` is an error buffer.
        unsafe { write_message(error, text) };
        return ptr::null_mut();
    }
    // SAFETY: the caller gives a terminated string.
    let name = unsafe { CStr::from_ptr(name) }.to_str().unwrap();
    script.journal.add(format!("create {name}"));
    let message = CString::new(script.message).unwrap();
    Box::into_raw(Box::new(FakeHandle { script, message, header: None, data: Vec::new() })).cast()
}

macro_rules! setter {
    ($name:ident) => {
        unsafe extern "C" fn $name(raw: *mut PcapT, value: c_int) -> c_int {
            // SAFETY: open handle.
            unsafe { handle(raw) }.script.journal.add(format!("{} {value}", stringify!($name)));
            0
        }
    };
}
setter!(set_snaplen);
setter!(set_promisc);
setter!(set_timeout);
setter!(set_buffer_size);

unsafe extern "C" fn set_tstamp_precision(raw: *mut PcapT, _: c_int) -> c_int {
    // SAFETY: open handle.
    if unsafe { handle(raw) }.script.nanos { 0 } else { -12 }
}

unsafe extern "C" fn get_tstamp_precision(raw: *mut PcapT) -> c_int {
    // SAFETY: open handle.
    c_int::from(unsafe { handle(raw) }.script.nanos)
}

unsafe extern "C" fn activate(raw: *mut PcapT) -> c_int {
    // SAFETY: open handle.
    unsafe { handle(raw) }.script.activate
}

unsafe extern "C" fn setnonblock(raw: *mut PcapT, value: c_int, _: *mut c_char) -> c_int {
    // SAFETY: open handle.
    unsafe { handle(raw) }.script.journal.add(format!("setnonblock {value}"));
    0
}

unsafe extern "C" fn datalink(raw: *mut PcapT) -> c_int {
    // SAFETY: open handle.
    unsafe { handle(raw) }.script.datalink
}

/// Accepts everything but the filter `bad`.
unsafe extern "C" fn compile(
    raw: *mut PcapT,
    program: *mut BpfProgram,
    filter: *const c_char,
    _: c_int,
    netmask: c_uint,
) -> c_int {
    // SAFETY: open handle and terminated string.
    let (handle, filter) = unsafe { (handle(raw), CStr::from_ptr(filter)) };
    assert_eq!(netmask, u32::MAX);
    if filter == c"bad" {
        handle.message = c"syntax error".into();
        return -1;
    }
    handle.script.journal.add(format!("compile {}", filter.to_str().unwrap()));
    // SAFETY: valid for writes. The box is released by `freecode`.
    unsafe { (*program).instructions = Box::into_raw(Box::new(0_u64)).cast() };
    0
}

unsafe extern "C" fn setfilter(raw: *mut PcapT, program: *mut BpfProgram) -> c_int {
    // SAFETY: both come from the calls above.
    unsafe {
        assert!(!(*program).instructions.is_null());
        handle(raw).script.setfilter
    }
}

unsafe extern "C" fn freecode(program: *mut BpfProgram) {
    // SAFETY: allocated by `compile`, freed once: the pointer is reset.
    unsafe {
        drop(Box::from_raw((*program).instructions.cast::<u64>()));
        (*program).instructions = ptr::null_mut();
    }
}

#[allow(clippy::useless_conversion, reason = "times are 64 bits wide on some platforms")]
unsafe extern "C" fn next_ex(
    raw: *mut PcapT,
    header: *mut *mut PcapPkthdr,
    data: *mut *const u8,
) -> c_int {
    // SAFETY: open handle.
    let handle = unsafe { handle(raw) };
    let (secs, fraction, bytes, caplen, len) = match handle.script.reads.pop_front() {
        None => return 0,
        Some(Read::Status(status)) => return status,
        Some(Read::NoPointers) => return 1,
        Some(Read::Oversized { data }) => (0, 0, data, u32::MAX, u32::MAX),
        Some(Read::Packet { secs, fraction, data, len }) => {
            let caplen = u32::try_from(data.len()).unwrap();
            (secs, fraction, data, caplen, len)
        }
    };
    handle.data = bytes;
    let ts = Timeval { secs: secs.into(), fraction: fraction.into() };
    let current = handle.header.insert(Box::new(PcapPkthdr { ts, caplen, len }));
    // SAFETY: both are valid for writes, and point to memory owned by the handle.
    unsafe {
        *header = &mut **current;
        *data = handle.data.as_ptr();
    }
    1
}

unsafe extern "C" fn stats(raw: *mut PcapT, stats: *mut PcapStat) -> c_int {
    let values =
        PcapStat { received: 10, dropped: 3, interface_dropped: 1, windows_only: [7, 0, 0] };
    // SAFETY: valid for writes, open handle.
    unsafe {
        *stats = values;
        handle(raw).script.stats
    }
}

unsafe extern "C" fn geterr(raw: *mut PcapT) -> *mut c_char {
    // SAFETY: open handle. The caller only reads the string.
    unsafe { handle(raw) }.message.as_ptr().cast_mut()
}

unsafe extern "C" fn statustostr(_: c_int) -> *const c_char {
    c"general meaning".as_ptr()
}

unsafe extern "C" fn close(raw: *mut PcapT) {
    // SAFETY: allocated by `create`, closed once.
    let handle = unsafe { Box::from_raw(raw.cast::<FakeHandle>()) };
    handle.script.journal.add("close");
}
