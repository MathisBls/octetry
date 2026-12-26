use crate::{
    CaptureError,
    ffi::{self, Api, Handle, Next},
};
use octetry_core::{CapturedPacket, LinkType, PacketMetadata, Timestamp};
use std::{
    ffi::CString,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Largest snapshot length accepted, which bounds the size of a packet.
pub const MAX_SNAPLEN: u32 = 256 * 1024;

const MIN_READ_TIMEOUT: Duration = Duration::from_millis(1);
const MAX_READ_TIMEOUT: Duration = Duration::from_secs(1);
/// Pause between two looks at an idle interface, where reads do not block.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Capture settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Asks the interface for traffic addressed to other machines too.
    pub promiscuous: bool,
    /// Bytes kept per packet, brought within `1..=MAX_SNAPLEN`.
    pub snaplen: u32,
    /// Size in bytes of the system capture buffer. `None` keeps the library default.
    pub buffer_size: Option<u32>,
    /// Longest wait of [`Capture::next_packet`], brought within 1 ms to 1 s.
    pub read_timeout: Duration,
    /// Filter in libpcap syntax, such as `tcp port 443`.
    pub filter: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            promiscuous: false,
            snaplen: MAX_SNAPLEN,
            buffer_size: None,
            read_timeout: Duration::from_millis(100),
            filter: None,
        }
    }
}

/// Outcome of [`Capture::next_packet`].
#[derive(Debug)]
pub enum Event<'a> {
    /// A packet, valid until the next call.
    Packet(CapturedPacket<'a>),
    /// Nothing arrived during the read timeout. The capture goes on.
    Timeout,
    /// The capture was stopped. Every later call returns this again.
    Stopped,
}

/// Counters of the capture library since the capture was opened.
///
/// They are 32 bits wide and wrap. Their exact meaning depends on the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Packets received.
    pub received: u32,
    /// Packets dropped because they were not read fast enough.
    pub dropped: u32,
    /// Packets dropped by the interface or its driver, where supported.
    pub interface_dropped: u32,
}

/// Stops a [`Capture`] from any thread. It can outlive the capture.
#[derive(Debug, Clone)]
pub struct StopHandle(Arc<AtomicBool>);

impl StopHandle {
    /// Asks for the stop. A waiting [`Capture::next_packet`] returns within its read timeout.
    pub fn stop(&self) {
        self.0.store(true, Ordering::Release);
    }
    /// True once a stop was asked for.
    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// How to wait for packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    /// The library returns when its read timeout expires, even on an idle interface.
    Library,
    /// Reads never block, and this crate sleeps between them.
    Poll,
}

impl Wait {
    /// pcap(3) warns that the read timeout may not end a read on an idle interface. Npcap honors
    /// it; elsewhere, polling is what keeps a capture stoppable.
    const PLATFORM: Self = if cfg!(windows) { Self::Library } else { Self::Poll };
}

/// A running capture. It can move to another thread, but serves one thread at a time.
#[derive(Debug)]
pub struct Capture {
    handle: Handle,
    link_type: LinkType,
    nanos: bool,
    packets: u64,
    read_timeout: Duration,
    wait: Wait,
    stop: StopHandle,
    warning: Option<String>,
}

impl Capture {
    /// Starts capturing on the interface with this [name](crate::Interface::name).
    pub fn open(interface: &str, options: &Options) -> Result<Self, CaptureError> {
        Self::open_with(Api::get()?, Wait::PLATFORM, interface, options)
    }

    pub(crate) fn open_with(
        api: Api,
        wait: Wait,
        interface: &str,
        options: &Options,
    ) -> Result<Self, CaptureError> {
        let name = CString::new(interface).map_err(|_| CaptureError::UnknownInterface {
            interface: interface.into(),
            detail: "the name contains a NUL character".into(),
        })?;
        let filter = options
            .filter
            .as_deref()
            .map(|text| match CString::new(text) {
                Ok(compiled) => Ok((text, compiled)),
                Err(_) => Err(bad_filter(text, "it contains a NUL character".into())),
            })
            .transpose()?;

        let snaplen = options.snaplen.clamp(1, MAX_SNAPLEN);
        let read_timeout = options.read_timeout.clamp(MIN_READ_TIMEOUT, MAX_READ_TIMEOUT);
        let mut handle = Handle::create(api, &name).map_err(library_error("open the interface"))?;
        handle
            .configure(&ffi::Settings {
                snaplen,
                promiscuous: options.promiscuous,
                timeout_ms: i32::try_from(read_timeout.as_millis()).unwrap_or(i32::MAX),
                buffer_size: options.buffer_size.map(|n| i32::try_from(n).unwrap_or(i32::MAX)),
            })
            .map_err(library_error("configure the capture"))?;

        let status = handle.activate();
        if status < 0 {
            return Err(activation_error(interface, status, handle.status_text(status)));
        }
        let warning = (status > 0).then(|| handle.status_text(status));

        if let Some((text, compiled)) = filter {
            handle.set_filter(&compiled).map_err(|error| match error {
                ffi::FilterError::Compile(detail) => bad_filter(text, detail),
                ffi::FilterError::Install(detail) => {
                    CaptureError::Library { operation: "install the capture filter", detail }
                }
            })?;
        }
        if wait == Wait::Poll {
            handle.set_nonblocking().map_err(library_error("configure the capture"))?;
        }
        let link_type = link_type(handle.datalink())?;
        Ok(Self {
            nanos: handle.has_nanoseconds(),
            handle,
            link_type,
            packets: 0,
            read_timeout,
            wait,
            stop: StopHandle(Arc::new(AtomicBool::new(false))),
            warning,
        })
    }

    /// Waits for the next packet, for at most the read timeout.
    ///
    /// Packets still buffered when the capture is stopped are not returned.
    pub fn next_packet(&mut self) -> Result<Event<'_>, CaptureError> {
        let start = Instant::now();
        let header = loop {
            if self.stop.is_stopped() {
                return Ok(Event::Stopped);
            }
            match self.handle.next() {
                Next::Packet(header) => break header,
                Next::Ended => {
                    self.stop.stop();
                    return Ok(Event::Stopped);
                }
                Next::Failed(detail) => {
                    return Err(CaptureError::Library {
                        operation: "read from the interface",
                        detail,
                    });
                }
                Next::Empty => {}
            }
            let left = self.read_timeout.saturating_sub(start.elapsed());
            if self.wait == Wait::Library || left.is_zero() {
                return Ok(Event::Timeout);
            }
            thread::sleep(left.min(POLL_INTERVAL));
        };
        self.packets += 1;
        let metadata = PacketMetadata {
            number: self.packets,
            timestamp: timestamp(header.secs, header.fraction, self.nanos),
            original_len: header.original_len,
            link_type: self.link_type,
        };
        Ok(Event::Packet(CapturedPacket { metadata, data: self.handle.data() }))
    }

    /// Handle that stops this capture from another thread.
    pub fn stop_handle(&self) -> StopHandle {
        self.stop.clone()
    }

    /// Link type of every packet of this capture.
    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Reads the counters.
    pub fn stats(&mut self) -> Result<Stats, CaptureError> {
        self.handle.stats().map_err(library_error("read the capture statistics"))
    }

    /// Reservation made by the library when opening, such as promiscuous mode not being supported.
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }
}

fn library_error(operation: &'static str) -> impl Fn(String) -> CaptureError {
    move |detail| CaptureError::Library { operation, detail }
}

fn bad_filter(filter: &str, detail: String) -> CaptureError {
    CaptureError::BadFilter { filter: filter.into(), detail }
}

fn activation_error(interface: &str, status: i32, detail: String) -> CaptureError {
    let interface = interface.into();
    match status {
        ffi::ERROR_NO_SUCH_DEVICE => CaptureError::UnknownInterface { interface, detail },
        ffi::ERROR_PERM_DENIED | ffi::ERROR_PROMISC_PERM_DENIED => {
            CaptureError::PermissionDenied { interface, detail }
        }
        ffi::ERROR_IFACE_NOT_UP => CaptureError::InterfaceDown { interface },
        _ => CaptureError::Library { operation: "start the capture", detail },
    }
}

/// Converts the `DLT_` value of the library to the `LINKTYPE_` value used in files. They are equal
/// but for a few old types, whose `DLT_` value depends on the platform.
fn link_type(datalink: i32) -> Result<LinkType, CaptureError> {
    let value = match datalink {
        11 => 100, // ATM_RFC1483
        12 => 101, // RAW
        other => other,
    };
    u16::try_from(value).map(LinkType).map_err(|_| CaptureError::Library {
        operation: "read the link type",
        detail: format!("unexpected value {datalink}"),
    })
}

/// An out-of-range fraction is carried over to the seconds.
fn timestamp(secs: i64, fraction: i64, nanos: bool) -> Timestamp {
    let (per_second, nanos_per_unit) = if nanos { (1_000_000_000, 1) } else { (1_000_000, 1_000) };
    let rest = fraction.rem_euclid(per_second) * nanos_per_unit;
    Timestamp {
        secs: secs.saturating_add(fraction.div_euclid(per_second)),
        nanos: u32::try_from(rest).unwrap_or(0),
    }
}
