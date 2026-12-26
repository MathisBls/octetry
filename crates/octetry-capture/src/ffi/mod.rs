//! Every call to the C library, behind safe types. Declarations follow the pcap(3) manual pages
//! and the public `pcap.h` header.

mod load;
mod sys;

#[cfg(test)]
pub(crate) mod fake;

use crate::{Interface, InterfaceFlags, Stats};
use std::{
    ffi::{CStr, c_char, c_int},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{self, NonNull},
    slice,
    sync::{Mutex, PoisonError},
};
pub(crate) use sys::Api;
use sys::{BpfProgram, PcapAddr, PcapIf, PcapPkthdr, PcapStat, PcapT, SockaddrLayout};

const ERROR_BREAK: c_int = -2;
pub(crate) const ERROR_NO_SUCH_DEVICE: c_int = -5;
pub(crate) const ERROR_PERM_DENIED: c_int = -8;
pub(crate) const ERROR_IFACE_NOT_UP: c_int = -9;
pub(crate) const ERROR_PROMISC_PERM_DENIED: c_int = -11;

const IF_LOOPBACK: u32 = 1;
const IF_UP: u32 = 2;
const IF_RUNNING: u32 = 4;

const NETMASK_UNKNOWN: u32 = u32::MAX;
const PRECISION_NANO: c_int = 1;

/// Bound on both linked lists, far above any real machine.
const MAX_LIST_LEN: usize = 4096;

/// Buffer that the library fills with a message.
struct ErrorBuffer([u8; 256]);

impl ErrorBuffer {
    fn new() -> Self {
        Self([0; 256])
    }
    fn as_mut_ptr(&mut self) -> *mut c_char {
        self.0.as_mut_ptr().cast()
    }
    fn text(&self) -> String {
        match CStr::from_bytes_until_nul(&self.0) {
            Ok(text) if !text.is_empty() => text.to_string_lossy().into_owned(),
            _ => "no detail given by the capture library".into(),
        }
    }
}

/// Copies a C string; `None` if it is null or empty.
///
/// # Safety
/// `text` is null or points to a NUL-terminated string.
unsafe fn copy_text(text: *const c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: not null, and terminated according to the caller.
    let text = unsafe { CStr::from_ptr(text) };
    (!text.is_empty()).then(|| text.to_string_lossy().into_owned())
}

impl Api {
    /// Lists the interfaces.
    pub(crate) fn devices(&self) -> Result<Vec<Interface>, String> {
        let mut first: *mut PcapIf = ptr::null_mut();
        let mut error = ErrorBuffer::new();
        // SAFETY: both pointers are valid for writes, and the buffer has PCAP_ERRBUF_SIZE bytes.
        if unsafe { (self.findalldevs)(&mut first, error.as_mut_ptr()) } != 0 {
            return Err(error.text());
        }
        let mut found = Vec::new();
        let mut next = first.cast_const();
        // SAFETY: `next` is null or a node of the list, which is freed only after the loop.
        while let Some(device) = unsafe { next.as_ref() } {
            if found.len() == MAX_LIST_LEN {
                break;
            }
            next = device.next;
            // SAFETY: the library gives null or terminated strings, and a well-formed list.
            let (name, description, addresses) = unsafe {
                (
                    copy_text(device.name),
                    copy_text(device.description),
                    copy_addresses(device.addresses),
                )
            };
            let Some(name) = name else { continue };
            let has = |flag| device.flags & flag != 0;
            found.push(Interface {
                name,
                description,
                addresses,
                flags: InterfaceFlags {
                    up: has(IF_UP),
                    running: has(IF_RUNNING),
                    loopback: has(IF_LOOPBACK),
                },
            });
        }
        // SAFETY: `first` comes from pcap_findalldevs, and nothing borrowed from it remains.
        unsafe { (self.freealldevs)(first) };
        Ok(found)
    }
}

/// # Safety
/// `next` is null or the head of a well-formed list of addresses.
unsafe fn copy_addresses(mut next: *const PcapAddr) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for _ in 0..MAX_LIST_LEN {
        // SAFETY: `next` is null or a live node, according to the caller.
        let Some(node) = (unsafe { next.as_ref() }) else { break };
        next = node.next;
        // SAFETY: `addr` is null or a complete socket address of this platform.
        found.extend(unsafe { read_address(node.addr, SockaddrLayout::PLATFORM) });
    }
    found
}

/// Reads an IPv4 or IPv6 socket address; `None` for any other family.
///
/// # Safety
/// `address` is null, or points to a socket address with this layout that is complete for its
/// family.
unsafe fn read_address(address: *const u8, layout: SockaddrLayout) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: every socket address starts with at least these two bytes.
    let head = unsafe { address.cast::<[u8; 2]>().read() };
    let family = layout.family(head);
    if family == layout.inet {
        // SAFETY: sockaddr_in has its address at offset 4. A byte array needs no alignment.
        let octets = unsafe { address.add(4).cast::<[u8; 4]>().read() };
        Some(Ipv4Addr::from(octets).into())
    } else if family == layout.inet6 {
        // SAFETY: sockaddr_in6 has its address at offset 8. A byte array needs no alignment.
        let octets = unsafe { address.add(8).cast::<[u8; 16]>().read() };
        Some(Ipv6Addr::from(octets).into())
    } else {
        None
    }
}

/// Values applied before activation.
pub(crate) struct Settings {
    pub(crate) snaplen: u32,
    pub(crate) promiscuous: bool,
    pub(crate) timeout_ms: c_int,
    pub(crate) buffer_size: Option<c_int>,
}

pub(crate) enum FilterError {
    Compile(String),
    Install(String),
}

/// Header of a packet, with the time in the units of the capture.
pub(crate) struct Header {
    pub(crate) secs: i64,
    pub(crate) fraction: i64,
    pub(crate) original_len: u32,
}

pub(crate) enum Next {
    /// The bytes are in [`Handle::data`].
    Packet(Header),
    Empty,
    Ended,
    Failed(String),
}

/// An open `pcap_t`, closed on drop.
#[derive(Debug)]
pub(crate) struct Handle {
    api: Api,
    raw: NonNull<PcapT>,
    /// Bytes of the current packet, owned by the library. Null when there is none.
    ///
    /// Valid until the next read, filter change or close: each needs `&mut self`, and resets it.
    data: *const u8,
    data_len: usize,
    snaplen: usize,
}

// SAFETY: a pcap_t is not tied to the thread that created it; it only must not be used by two
// threads at once. `Handle` is its sole owner and is not `Sync`.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `raw` is open, and nothing can use it after the drop.
        unsafe { (self.api.close)(self.raw.as_ptr()) };
    }
}

impl Handle {
    pub(crate) fn create(api: Api, interface: &CStr) -> Result<Self, String> {
        let mut error = ErrorBuffer::new();
        // SAFETY: terminated name, and a buffer of PCAP_ERRBUF_SIZE bytes.
        let raw = unsafe { (api.create)(interface.as_ptr(), error.as_mut_ptr()) };
        let raw = NonNull::new(raw).ok_or_else(|| error.text())?;
        Ok(Self { api, raw, data: ptr::null(), data_len: 0, snaplen: 0 })
    }

    pub(crate) fn configure(&mut self, settings: &Settings) -> Result<(), String> {
        let snaplen = c_int::try_from(settings.snaplen).unwrap_or(c_int::MAX);
        self.snaplen = usize::try_from(settings.snaplen).unwrap_or(usize::MAX);
        let raw = self.raw.as_ptr();
        // SAFETY: `raw` is open, and these functions only take numbers.
        let statuses = unsafe {
            [
                (self.api.set_snaplen)(raw, snaplen),
                (self.api.set_promisc)(raw, c_int::from(settings.promiscuous)),
                (self.api.set_timeout)(raw, settings.timeout_ms),
                settings.buffer_size.map_or(0, |size| (self.api.set_buffer_size)(raw, size)),
            ]
        };
        if let Some(status) = statuses.into_iter().find(|status| *status != 0) {
            return Err(self.status_text(status));
        }
        if let Some(set_precision) = self.api.set_tstamp_precision {
            // Refused where unsupported: the capture then stays in microseconds.
            // SAFETY: as above.
            unsafe { set_precision(raw, PRECISION_NANO) };
        }
        Ok(())
    }

    /// Returns 0, a positive warning or a negative error.
    pub(crate) fn activate(&mut self) -> c_int {
        // SAFETY: `raw` is open.
        unsafe { (self.api.activate)(self.raw.as_ptr()) }
    }

    /// Last message of the handle, or the general meaning of `status`.
    pub(crate) fn status_text(&self, status: c_int) -> String {
        // SAFETY: `raw` is open. Both functions return a terminated string that stays valid until
        // the next call, and it is copied at once.
        let text = unsafe {
            copy_text((self.api.geterr)(self.raw.as_ptr()))
                .or_else(|| copy_text((self.api.statustostr)(status)))
        };
        text.unwrap_or_else(|| format!("status {status}"))
    }

    pub(crate) fn set_filter(&mut self, filter: &CStr) -> Result<(), FilterError> {
        // The compiler of libpcap was not reentrant before version 1.8.
        static COMPILER: Mutex<()> = Mutex::new(());

        self.forget_packet();
        let raw = self.raw.as_ptr();
        let mut program = BpfProgram { len: 0, instructions: ptr::null_mut() };
        let status = {
            let _guard = COMPILER.lock().unwrap_or_else(PoisonError::into_inner);
            // SAFETY: `raw` is activated, `program` is valid for writes, the filter is terminated.
            unsafe { (self.api.compile)(raw, &mut program, filter.as_ptr(), 1, NETMASK_UNKNOWN) }
        };
        if status != 0 {
            return Err(FilterError::Compile(self.status_text(status)));
        }
        // SAFETY: `program` was filled by pcap_compile. The library copies what it keeps.
        let status = unsafe { (self.api.setfilter)(raw, &mut program) };
        // SAFETY: `program` is freed once and not used afterwards.
        unsafe { (self.api.freecode)(&mut program) };
        if status == 0 { Ok(()) } else { Err(FilterError::Install(self.status_text(status))) }
    }

    pub(crate) fn set_nonblocking(&mut self) -> Result<(), String> {
        let mut error = ErrorBuffer::new();
        // SAFETY: `raw` is activated, and the buffer has PCAP_ERRBUF_SIZE bytes.
        match unsafe { (self.api.setnonblock)(self.raw.as_ptr(), 1, error.as_mut_ptr()) } {
            0 => Ok(()),
            _ => Err(error.text()),
        }
    }

    pub(crate) fn datalink(&self) -> c_int {
        // SAFETY: `raw` is activated.
        unsafe { (self.api.datalink)(self.raw.as_ptr()) }
    }

    /// True if packet times are in nanoseconds instead of microseconds.
    pub(crate) fn has_nanoseconds(&self) -> bool {
        // SAFETY: `raw` is open.
        self.api
            .get_tstamp_precision
            .is_some_and(|get| unsafe { get(self.raw.as_ptr()) } == PRECISION_NANO)
    }

    #[allow(clippy::useless_conversion, reason = "times are 64 bits wide on some platforms")]
    pub(crate) fn next(&mut self) -> Next {
        self.forget_packet();
        let mut header: *mut PcapPkthdr = ptr::null_mut();
        let mut data: *const u8 = ptr::null();
        // SAFETY: `raw` is activated, and both pointers are valid for writes.
        let status = unsafe { (self.api.next_ex)(self.raw.as_ptr(), &mut header, &mut data) };
        match status {
            1 => {}
            0 => return Next::Empty,
            ERROR_BREAK => return Next::Ended,
            _ => return Next::Failed(self.status_text(status)),
        }
        // SAFETY: on success the library points `header` to a header valid until the next read.
        let Some(header) = (unsafe { header.as_ref() }).filter(|_| !data.is_null()) else {
            return Next::Failed("the capture library returned no packet".into());
        };
        self.data = data;
        // Never more than was asked for, whatever the library says.
        self.data_len = usize::try_from(header.caplen).unwrap_or(0).min(self.snaplen);
        Next::Packet(Header {
            secs: header.ts.secs.into(),
            fraction: header.ts.fraction.into(),
            original_len: header.len,
        })
    }

    /// Bytes of the packet returned by the last [`next`](Self::next); empty if there is none.
    pub(crate) fn data(&self) -> &[u8] {
        if self.data.is_null() {
            return &[];
        }
        // SAFETY: the library guarantees `caplen` readable bytes, and `data_len` is at most that.
        // They stay valid while `self` is borrowed: see the field documentation.
        unsafe { slice::from_raw_parts(self.data, self.data_len) }
    }

    fn forget_packet(&mut self) {
        self.data = ptr::null();
        self.data_len = 0;
    }

    pub(crate) fn stats(&mut self) -> Result<Stats, String> {
        let mut stats = PcapStat::default();
        // SAFETY: `raw` is activated, and `stats` is at least as large as the platform's struct.
        match unsafe { (self.api.stats)(self.raw.as_ptr(), &mut stats) } {
            0 => Ok(Stats {
                received: stats.received,
                dropped: stats.dropped,
                interface_dropped: stats.interface_dropped,
            }),
            status => Err(self.status_text(status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8], layout: SockaddrLayout) -> Option<IpAddr> {
        assert!(bytes.len() >= 24);
        // SAFETY: 24 bytes cover everything read for either family.
        unsafe { read_address(bytes.as_ptr(), layout) }
    }

    #[test]
    fn addresses_are_read_with_the_layout_of_each_platform() {
        let v6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let layouts = [
            (SockaddrLayout::WINDOWS, 2_u16.to_ne_bytes(), 23_u16.to_ne_bytes()),
            (SockaddrLayout::LINUX, 2_u16.to_ne_bytes(), 10_u16.to_ne_bytes()),
            (SockaddrLayout::MACOS, [16, 2], [28, 30]),
        ];
        for (layout, inet, inet6) in layouts {
            // One extra byte in front, so that every address is misaligned.
            let mut bytes = [0; 25];
            bytes[1..3].copy_from_slice(&inet);
            bytes[5..9].copy_from_slice(&[192, 0, 2, 7]);
            assert_eq!(read(&bytes[1..], layout), Some(Ipv4Addr::new(192, 0, 2, 7).into()));

            let mut bytes = [0; 25];
            bytes[1..3].copy_from_slice(&inet6);
            bytes[9..].copy_from_slice(&v6);
            assert_eq!(read(&bytes[1..], layout), Some(Ipv6Addr::from(v6).into()));

            // Link-layer families: AF_PACKET is 17, AF_LINK is 18.
            assert_eq!(read(&[17; 24], layout), None);
        }
        // SAFETY: null is allowed.
        assert_eq!(unsafe { read_address(ptr::null(), SockaddrLayout::LINUX) }, None);
    }

    #[test]
    fn an_unterminated_or_empty_message_is_replaced() {
        assert_eq!(ErrorBuffer([b'x'; 256]).text(), "no detail given by the capture library");
        assert_eq!(ErrorBuffer::new().text(), "no detail given by the capture library");
    }
}
