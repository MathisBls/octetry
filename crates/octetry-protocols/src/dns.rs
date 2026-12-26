//! DNS (RFC 1035, 3596, 2782, 6891, 9460) over UDP and TCP, and multicast DNS (RFC 6762).

use crate::support::{
    children, first, len32, opaque, raw, unsigned, within, write_text, write_value,
};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldRef, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt::{self, Write as _};

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const HEADER_LEN: usize = 12;
/// Smallest question: root name, type and class.
const MIN_QUESTION: usize = 5;
/// Smallest record: root name, type, class, time to live and data length.
const MIN_RECORD: usize = 11;
/// Length of a name on the wire, final zero included (RFC 1035, 3.1).
const MAX_NAME: usize = 255;
/// Compression pointers followed for one name.
const MAX_JUMPS: usize = 32;
/// Answers quoted in the summary.
const MAX_SUMMARY_ANSWERS: usize = 3;
/// Top bit of the class in multicast DNS: "unicast response" or "cache flush".
const MDNS_BIT: u16 = 0x8000;

const A: u16 = 1;
const NS: u16 = 2;
const CNAME: u16 = 5;
const SOA: u16 = 6;
const PTR: u16 = 12;
const MX: u16 = 15;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const SRV: u16 = 33;
const DNAME: u16 = 39;
const OPT: u16 = 41;
const SVCB: u16 = 64;
const HTTPS: u16 = 65;
const INTERNET: u16 = 1;
const UPDATE: u8 = 5;

macro_rules! fields {
    ($($(#[$doc:meta])* $id:ident = $name:literal, $label:literal, $kind:expr $(, $names:expr)?;)*) => {
        $($(#[$doc])* pub static $id: FieldSpec =
            FieldSpec::new($name, $label, $kind)$(.with_names($names))?;)*
        /// Protocol description, shared by the three transports.
        pub static DNS: ProtocolSpec = ProtocolSpec {
            root: FieldSpec::new("dns", "Domain Name System", FieldKind::Protocol),
            short_name: "DNS",
            fields: &[$(&$id),*],
        };
    };
}

fields! {
    /// One message of a TCP segment.
    MESSAGE = "dns.message", "Message", FieldKind::Group;
    /// Length prefix over TCP.
    TCP_LENGTH = "dns.length", "Length", DEC;
    /// Transaction identifier.
    ID = "dns.id", "Transaction ID", HEX;
    /// The sixteen flag bits.
    FLAGS = "dns.flags", "Flags", HEX;
    /// Response.
    FLAG_RESPONSE = "dns.flags.response", "Response", FieldKind::Bool;
    /// Operation.
    OPCODE = "dns.flags.opcode", "Opcode", DEC, opcode_name;
    /// Authoritative answer.
    FLAG_AUTHORITATIVE = "dns.flags.authoritative", "Authoritative", FieldKind::Bool;
    /// Truncated message.
    FLAG_TRUNCATED = "dns.flags.truncated", "Truncated", FieldKind::Bool;
    /// Recursion desired.
    FLAG_RECURSION_DESIRED = "dns.flags.recdesired", "Recursion Desired", FieldKind::Bool;
    /// Recursion available.
    FLAG_RECURSION_AVAILABLE = "dns.flags.recavail", "Recursion Available", FieldKind::Bool;
    /// Reserved bit.
    FLAG_RESERVED = "dns.flags.z", "Reserved", FieldKind::Bool;
    /// Answer authenticated by the server (DNSSEC).
    FLAG_AUTHENTICATED = "dns.flags.authenticated", "Answer Authenticated", FieldKind::Bool;
    /// Checking disabled (DNSSEC).
    FLAG_CHECKING_DISABLED = "dns.flags.checkdisable", "Checking Disabled", FieldKind::Bool;
    /// Response code, without the EDNS extension.
    RCODE = "dns.flags.rcode", "Response Code", DEC, rcode_name;
    /// Number of questions.
    QUESTION_COUNT = "dns.count.queries", "Questions", DEC;
    /// Number of answers.
    ANSWER_COUNT = "dns.count.answers", "Answers", DEC;
    /// Number of authority records.
    AUTHORITY_COUNT = "dns.count.auth_rr", "Authority Records", DEC;
    /// Number of additional records.
    ADDITIONAL_COUNT = "dns.count.add_rr", "Additional Records", DEC;
    /// Question section.
    QUESTIONS = "dns.queries", "Questions", FieldKind::Group;
    /// Answer section.
    ANSWERS = "dns.answers", "Answers", FieldKind::Group;
    /// Authority section.
    AUTHORITIES = "dns.authorities", "Authority Records", FieldKind::Group;
    /// Additional section.
    ADDITIONALS = "dns.additionals", "Additional Records", FieldKind::Group;
    /// One question.
    QUESTION = "dns.qry", "Question", FieldKind::Group;
    /// Name asked for.
    QUERY_NAME = "dns.qry.name", "Name", FieldKind::Text;
    /// Type asked for.
    QUERY_TYPE = "dns.qry.type", "Type", DEC, type_name;
    /// Class asked for.
    QUERY_CLASS = "dns.qry.class", "Class", HEX, class_name;
    /// Multicast DNS: a unicast response is welcome.
    QUERY_UNICAST = "dns.qry.qu", "Unicast Response", FieldKind::Bool;
    /// One resource record.
    RECORD = "dns.resp", "Record", FieldKind::Group;
    /// Owner of the record.
    RECORD_NAME = "dns.resp.name", "Name", FieldKind::Text;
    /// Type of the record.
    RECORD_TYPE = "dns.resp.type", "Type", DEC, type_name;
    /// Class of the record.
    RECORD_CLASS = "dns.resp.class", "Class", HEX, class_name;
    /// Multicast DNS: replaces what is cached.
    CACHE_FLUSH = "dns.resp.cache_flush", "Cache Flush", FieldKind::Bool;
    /// Time to live, in seconds.
    TTL = "dns.resp.ttl", "Time to Live", DEC;
    /// Length of the record data.
    DATA_LENGTH = "dns.resp.len", "Data Length", DEC;
    /// Record data that is not decoded.
    DATA = "dns.data", "Data", FieldKind::Bytes;
    /// IPv4 address.
    ADDRESS = "dns.a", "Address", FieldKind::Ipv4;
    /// IPv6 address.
    ADDRESS6 = "dns.aaaa", "IPv6 Address", FieldKind::Ipv6;
    /// Canonical name.
    CANONICAL_NAME = "dns.cname", "Canonical Name", FieldKind::Text;
    /// Delegation name (RFC 6672).
    DELEGATION_NAME = "dns.dname", "Delegation Name", FieldKind::Text;
    /// Name server.
    NAME_SERVER = "dns.ns", "Name Server", FieldKind::Text;
    /// Name a pointer record leads to.
    POINTER = "dns.ptr.domain_name", "Domain Name", FieldKind::Text;
    /// Preference of a mail exchange.
    MX_PREFERENCE = "dns.mx.preference", "Preference", DEC;
    /// Mail exchange.
    MX_EXCHANGE = "dns.mx.mail_exchange", "Mail Exchange", FieldKind::Text;
    /// One character string.
    TEXT = "dns.txt", "Text", FieldKind::Text;
    /// Primary name server.
    SOA_PRIMARY = "dns.soa.mname", "Primary Name Server", FieldKind::Text;
    /// Mailbox in charge.
    SOA_MAILBOX = "dns.soa.rname", "Responsible Mailbox", FieldKind::Text;
    /// Version of the zone.
    SOA_SERIAL = "dns.soa.serial_number", "Serial Number", DEC;
    /// Refresh interval, in seconds.
    SOA_REFRESH = "dns.soa.refresh_interval", "Refresh Interval", DEC;
    /// Retry interval, in seconds.
    SOA_RETRY = "dns.soa.retry_interval", "Retry Interval", DEC;
    /// Expire limit, in seconds.
    SOA_EXPIRE = "dns.soa.expire_limit", "Expire Limit", DEC;
    /// Time to live of negative answers (RFC 2308), in seconds.
    SOA_MINIMUM = "dns.soa.minimum_ttl", "Minimum TTL", DEC;
    /// Priority of a service.
    SRV_PRIORITY = "dns.srv.priority", "Priority", DEC;
    /// Weight of a service.
    SRV_WEIGHT = "dns.srv.weight", "Weight", DEC;
    /// Port of a service.
    SRV_PORT = "dns.srv.port", "Port", FieldKind::Port;
    /// Host of a service.
    SRV_TARGET = "dns.srv.target", "Target", FieldKind::Text;
    /// Priority of a binding; 0 is an alias.
    SVCB_PRIORITY = "dns.svcb.svcpriority", "Service Priority", DEC;
    /// Target of a binding; "." is the owner itself.
    SVCB_TARGET = "dns.svcb.targetname", "Target Name", FieldKind::Text;
    /// One service parameter.
    SVCB_PARAM = "dns.svcb.svcparam", "Service Parameter", FieldKind::Group;
    /// Parameter key.
    SVCB_KEY = "dns.svcb.svcparam.key", "Key", DEC, svcb_key_name;
    /// Parameter length.
    SVCB_LENGTH = "dns.svcb.svcparam.length", "Length", DEC;
    /// Parameter value that is not decoded.
    SVCB_VALUE = "dns.svcb.svcparam.value", "Value", FieldKind::Bytes;
    /// Application protocol.
    SVCB_ALPN = "dns.svcb.svcparam.alpn", "ALPN", FieldKind::Text;
    /// Alternative port.
    SVCB_PORT = "dns.svcb.svcparam.port", "Port", FieldKind::Port;
    /// IPv4 address hint.
    SVCB_IPV4 = "dns.svcb.svcparam.ipv4hint.ip", "IPv4 Hint", FieldKind::Ipv4;
    /// IPv6 address hint.
    SVCB_IPV6 = "dns.svcb.svcparam.ipv6hint.ip", "IPv6 Hint", FieldKind::Ipv6;
    /// EDNS: largest UDP payload accepted.
    EDNS_SIZE = "dns.rr.udp_payload_size", "UDP Payload Size", DEC;
    /// EDNS: high bits of the response code.
    EDNS_RCODE = "dns.resp.ext_rcode", "Response Code High Bits", HEX;
    /// EDNS: whole response code, the high bits followed by those of the header.
    EXTENDED_RCODE = "dns.rcode.extended", "Extended Response Code", DEC, rcode_name;
    /// EDNS version.
    EDNS_VERSION = "dns.resp.edns0_version", "EDNS Version", DEC;
    /// EDNS flags.
    EDNS_FLAGS = "dns.resp.z", "EDNS Flags", HEX;
    /// EDNS: DNSSEC records are welcome.
    EDNS_DO = "dns.resp.z.do", "DNSSEC OK", FieldKind::Bool;
    /// One EDNS option.
    EDNS_OPTION = "dns.opt", "Option", FieldKind::Group;
    /// Option code.
    EDNS_CODE = "dns.opt.code", "Code", DEC, option_name;
    /// Option length.
    EDNS_LENGTH = "dns.opt.len", "Length", DEC;
    /// Option data.
    EDNS_DATA = "dns.opt.data", "Data", FieldKind::Bytes;
}

/// Record data worth quoting in the summary.
static SUMMARY: [&FieldSpec; 12] = [
    &ADDRESS,
    &ADDRESS6,
    &CANONICAL_NAME,
    &DELEGATION_NAME,
    &NAME_SERVER,
    &POINTER,
    &MX_EXCHANGE,
    &TEXT,
    &SRV_TARGET,
    &SOA_PRIMARY,
    &SVCB_TARGET,
    &DATA,
];

/// How messages are carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// One message per datagram.
    Udp,
    /// Messages preceded by their length.
    Tcp,
    /// Multicast DNS: one message per datagram, and a flag in the class.
    Multicast,
}

/// DNS dissector.
pub struct Dns(pub Transport);

impl Dissector for Dns {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&DNS)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        self.0 != Transport::Tcp || starts_with_prefix(input.captured()) || is_bare_message(input)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        if self.0 != Transport::Tcp {
            message(cx, &mut input, self.0)?;
            if input.wire_len() == 0 {
                return Ok(Next::Done);
            }
            cx.report(DiagnosticKind::Anomaly("data after the DNS message"), input.range());
            return Ok(Next::Opaque(OpaqueReason::Data, input));
        }
        let mut input = input.in_stream();
        if is_bare_message(input) {
            cx.group_from(&MESSAGE, StoredValue::None, input.offset(), |cx| {
                message(cx, &mut input, self.0)
            })?;
        }
        while input.wire_len() > 0 {
            cx.group_from(&MESSAGE, StoredValue::None, input.offset(), |cx| {
                let len = cx.u16(&mut input, &TCP_LENGTH)?;
                within(cx, &mut input, len.into(), |cx, part| message(cx, part, self.0))
            })?;
        }
        Ok(Next::Done)
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(root) = layer.root() else { return Ok(()) };
        summary(children(layer, &MESSAGE).next().unwrap_or(root), out)
    }
}

/// A segment may start anywhere in the stream, so a length prefix is trusted only if the
/// header after it is plausible: known opcode, clear reserved bit, no response code in a
/// query, at most one question, and counts that the announced length can hold.
fn starts_with_prefix(bytes: &[u8]) -> bool {
    let Some((prefix, message)) = bytes.split_first_chunk::<2>() else { return false };
    let Some((flags, [questions, records @ ..])) = plausible_header(message) else {
        return false;
    };
    let records: usize = records.into_iter().sum();
    let is_response = flags & 0x8000 != 0;
    questions <= 1
        && (is_response || flags & 0xF == 0)
        && usize::from(u16::from_be_bytes(*prefix))
            >= HEADER_LEN + questions * MIN_QUESTION + records * MIN_RECORD
}

/// Whether a segment is exactly one message, its length prefix having been sent alone in
/// the segment before (RFC 7766, 8, advises against it, but it happens).
fn is_bare_message(input: Input<'_>) -> bool {
    let bytes = input.captured();
    let has_exact_prefix = bytes
        .split_first_chunk::<2>()
        .is_some_and(|(prefix, message)| usize::from(u16::from_be_bytes(*prefix)) == message.len());
    len32(bytes.len()) == input.wire_len()
        && !(has_exact_prefix && starts_with_prefix(bytes))
        && message_len(bytes) == Some(bytes.len())
}

/// Flags, then number of questions, answers, authority and additional records.
fn plausible_header(bytes: &[u8]) -> Option<(u16, [usize; 4])> {
    let &[_, _, f1, f2, q1, q2, a1, a2, n1, n2, r1, r2] = bytes.first_chunk::<HEADER_LEN>()?;
    opcode_name((f1 >> 3 & 0xF).into())?;
    let counts = [[q1, q2], [a1, a2], [n1, n2], [r1, r2]];
    let counts = counts.map(|raw| usize::from(u16::from_be_bytes(raw)));
    (f2 & 0x40 == 0).then_some((u16::from_be_bytes([f1, f2]), counts))
}

/// Length of the message at the start of `bytes`, if it holds at least one question or
/// record and all of them are there. Each one takes bytes, which bounds the loops.
fn message_len(bytes: &[u8]) -> Option<usize> {
    let (_, [questions, records @ ..]) = plausible_header(bytes)?;
    let records: usize = records.into_iter().sum();
    if questions + records == 0 {
        return None;
    }
    let mut position = HEADER_LEN;
    for _ in 0..questions {
        position = skip_name(bytes, position)? + 4;
    }
    for _ in 0..records {
        let fixed = skip_name(bytes, position)?;
        // Type, class and time to live come before the data length.
        let len = bytes.get(fixed + 8..)?.first_chunk::<2>()?;
        position = fixed + 10 + usize::from(u16::from_be_bytes(*len));
    }
    (position <= bytes.len()).then_some(position)
}

/// Position after the name found at `position`.
fn skip_name(bytes: &[u8], mut position: usize) -> Option<usize> {
    loop {
        let head = *bytes.get(position)?;
        match head >> 6 {
            0 if head == 0 => return Some(position + 1),
            0 => position += 1 + usize::from(head),
            3 => return Some(position + 2),
            _ => return None,
        }
    }
}

fn message(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    transport: Transport,
) -> Result<(), Stop> {
    let (bytes, base) = (input.captured(), input.offset());
    let multicast = transport == Transport::Multicast;
    cx.u16(input, &ID)?;
    let (raw, range) = cx.array(input, &FLAGS)?;
    let flags = u16::from_be_bytes(raw);
    let opcode = emit_flags(cx, flags, range);
    let questions = cx.u16(input, &QUESTION_COUNT)?;
    let answers = cx.u16(input, &ANSWER_COUNT)?;
    let authorities = cx.u16(input, &AUTHORITY_COUNT)?;
    let additionals = cx.u16(input, &ADDITIONAL_COUNT)?;

    let mut reader =
        Reader { bytes, base, name: String::new(), multicast, opcode, rcode: flags & 0xF };
    if questions > 0 {
        cx.group_from(&QUESTIONS, StoredValue::None, input.offset(), |cx| {
            (0..questions).try_for_each(|_| reader.question(cx, input))
        })?;
    }
    for (section, count) in
        [(&ANSWERS, answers), (&AUTHORITIES, authorities), (&ADDITIONALS, additionals)]
    {
        if count > 0 {
            cx.group_from(section, StoredValue::None, input.offset(), |cx| {
                (0..count).try_for_each(|_| reader.record(cx, input))
            })?;
        }
    }
    Ok(())
}

/// Returns the opcode.
fn emit_flags(cx: &mut DissectionContext<'_>, flags: u16, range: ByteRange) -> u8 {
    let [high, low] = flags.to_be_bytes();
    let first = ByteRange::at(range.start(), 1);
    let second = ByteRange::at(range.start().saturating_add(1), 1);
    let opcode = high >> 3 & 0xF;
    cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
        let mut bit = |spec, byte: u8, mask, at| {
            cx.add(spec, StoredValue::Bool(byte & mask != 0), at);
        };
        bit(&FLAG_RESPONSE, high, 0x80, first);
        bit(&FLAG_AUTHORITATIVE, high, 0x04, first);
        bit(&FLAG_TRUNCATED, high, 0x02, first);
        bit(&FLAG_RECURSION_DESIRED, high, 0x01, first);
        bit(&FLAG_RECURSION_AVAILABLE, low, 0x80, second);
        bit(&FLAG_RESERVED, low, 0x40, second);
        bit(&FLAG_AUTHENTICATED, low, 0x20, second);
        bit(&FLAG_CHECKING_DISABLED, low, 0x10, second);
        cx.add(&OPCODE, StoredValue::Unsigned(opcode.into()), first);
        cx.add(&RCODE, StoredValue::Unsigned((low & 0xF).into()), second);
    });
    opcode
}

/// What decoding a record needs besides its own bytes.
struct Reader<'a> {
    /// Captured part of the message: compression pointers count from its start.
    bytes: &'a [u8],
    /// Position of the message in the packet.
    base: u32,
    /// Last name read, reused to avoid an allocation per name.
    name: String,
    multicast: bool,
    opcode: u8,
    /// Response code of the header.
    rcode: u16,
}

impl Reader<'_> {
    fn question(
        &mut self,
        cx: &mut DissectionContext<'_>,
        input: &mut Input<'_>,
    ) -> Result<(), Stop> {
        cx.group_from(&QUESTION, StoredValue::None, input.offset(), |cx| {
            self.name(cx, input, &QUERY_NAME)?;
            cx.u16(input, &QUERY_TYPE)?;
            self.class(cx, input, &QUERY_CLASS, &QUERY_UNICAST)?;
            Ok(())
        })
    }

    fn record(
        &mut self,
        cx: &mut DissectionContext<'_>,
        input: &mut Input<'_>,
    ) -> Result<(), Stop> {
        cx.group_from(&RECORD, StoredValue::None, input.offset(), |cx| {
            self.name(cx, input, &RECORD_NAME)?;
            let kind = cx.u16(input, &RECORD_TYPE)?;
            let mut class = INTERNET;
            if kind == OPT {
                cx.u16(input, &EDNS_SIZE)?;
                let at = ByteRange::at(input.offset(), 1);
                let high = cx.u8(input, &EDNS_RCODE)?;
                let rcode = u16::from(high) << 4 | self.rcode;
                cx.add(&EXTENDED_RCODE, StoredValue::Unsigned(rcode.into()), at);
                cx.u8(input, &EDNS_VERSION)?;
                let (raw, range) = cx.array(input, &EDNS_FLAGS)?;
                let flags = u16::from_be_bytes(raw);
                cx.group(&EDNS_FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
                    let at = ByteRange::at(range.start(), 1);
                    cx.add(&EDNS_DO, StoredValue::Bool(flags & 0x8000 != 0), at);
                });
            } else {
                class = self.class(cx, input, &RECORD_CLASS, &CACHE_FLUSH)?;
                cx.u32(input, &TTL)?;
            }
            let len = cx.u16(input, &DATA_LENGTH)?;
            // Updates delete records by naming them without data (RFC 2136, 2.5).
            if len == 0 && self.opcode == UPDATE {
                return Ok(());
            }
            within(cx, input, len.into(), |cx, data| self.data(cx, data, kind, class, len))
        })
    }

    fn class(
        &self,
        cx: &mut DissectionContext<'_>,
        input: &mut Input<'_>,
        spec: &'static FieldSpec,
        flag: &'static FieldSpec,
    ) -> Result<u16, Stop> {
        if !self.multicast {
            return cx.u16(input, spec);
        }
        let (raw, range) = cx.array(input, spec)?;
        let value = u16::from_be_bytes(raw);
        let class = value & !MDNS_BIT;
        cx.add(spec, StoredValue::Unsigned(class.into()), range);
        let at = ByteRange::at(range.start(), 1);
        cx.add(flag, StoredValue::Bool(value & MDNS_BIT != 0), at);
        Ok(class)
    }

    fn data(
        &mut self,
        cx: &mut DissectionContext<'_>,
        data: &mut Input<'_>,
        kind: u16,
        class: u16,
        len: u16,
    ) -> Result<(), Stop> {
        // These types are defined for the Internet class only.
        if matches!(kind, A | AAAA | SRV | SVCB | HTTPS) && class != INTERNET {
            return opaque(cx, data, &DATA, len.into());
        }
        match kind {
            A | AAAA => {
                let expected = if kind == A { 4 } else { 16 };
                if len != expected {
                    let size = u32::from(expected);
                    let kind = DiagnosticKind::InvalidLength {
                        declared: len.into(),
                        min: size,
                        max: size,
                    };
                    cx.report(kind, data.range());
                    return opaque(cx, data, &DATA, len.into());
                }
                if kind == A { ipv4(cx, data, &ADDRESS) } else { ipv6(cx, data, &ADDRESS6) }
            }
            NS => self.name(cx, data, &NAME_SERVER),
            CNAME => self.name(cx, data, &CANONICAL_NAME),
            DNAME => self.name(cx, data, &DELEGATION_NAME),
            PTR => self.name(cx, data, &POINTER),
            MX => {
                cx.u16(data, &MX_PREFERENCE)?;
                self.name(cx, data, &MX_EXCHANGE)
            }
            TXT => strings(cx, data, &TEXT),
            SOA => {
                self.name(cx, data, &SOA_PRIMARY)?;
                self.name(cx, data, &SOA_MAILBOX)?;
                for spec in [&SOA_SERIAL, &SOA_REFRESH, &SOA_RETRY, &SOA_EXPIRE, &SOA_MINIMUM] {
                    cx.u32(data, spec)?;
                }
                Ok(())
            }
            SRV => {
                cx.u16(data, &SRV_PRIORITY)?;
                cx.u16(data, &SRV_WEIGHT)?;
                cx.u16(data, &SRV_PORT)?;
                self.name(cx, data, &SRV_TARGET)
            }
            SVCB | HTTPS => {
                cx.u16(data, &SVCB_PRIORITY)?;
                self.name(cx, data, &SVCB_TARGET)?;
                while data.wire_len() > 0 {
                    cx.group_from(&SVCB_PARAM, StoredValue::None, data.offset(), |cx| {
                        let key = cx.u16(data, &SVCB_KEY)?;
                        let len = cx.u16(data, &SVCB_LENGTH)?;
                        within(cx, data, len.into(), |cx, value| parameter(cx, value, key))
                    })?;
                }
                Ok(())
            }
            OPT => {
                while data.wire_len() > 0 {
                    cx.group_from(&EDNS_OPTION, StoredValue::None, data.offset(), |cx| {
                        cx.u16(data, &EDNS_CODE)?;
                        let len = cx.u16(data, &EDNS_LENGTH)?;
                        opaque(cx, data, &EDNS_DATA, len.into())
                    })?;
                }
                Ok(())
            }
            _ => opaque(cx, data, &DATA, len.into()),
        }
    }

    /// Reads a name and emits it in presentation form. Its range covers the bytes found
    /// here, not those that a compression pointer designates.
    fn name(
        &mut self,
        cx: &mut DissectionContext<'_>,
        input: &mut Input<'_>,
        spec: &'static FieldSpec,
    ) -> Result<(), Stop> {
        let start = input.offset();
        let result = self.read_name(cx, input);
        let range = ByteRange::new(start, input.offset()).unwrap_or(ByteRange::at(start, 0));
        match result {
            Ok(()) => cx.add_text(spec, &self.name, range),
            Err(_) => cx.add(spec, StoredValue::Unavailable, range),
        }
        result
    }

    fn read_name(
        &mut self,
        cx: &mut DissectionContext<'_>,
        input: &mut Input<'_>,
    ) -> Result<(), Stop> {
        self.name.clear();
        let start = usize::try_from(input.offset().saturating_sub(self.base)).unwrap_or(0);
        let mut wire_len = 1;
        loop {
            let ([head], at) = take_array(cx, input)?;
            match head >> 6 {
                0 if head == 0 => break,
                0 => {
                    let (label, range) = cx.take(input, head.into())?;
                    if !self.push_label(label, &mut wire_len) {
                        return Err(cx.fail(DiagnosticKind::MalformedField, range));
                    }
                }
                3 => {
                    let ([low], _) = take_array(cx, input)?;
                    let target = usize::from(u16::from_be_bytes([head & 0x3F, low]));
                    if !self.follow(target, start, wire_len) {
                        let range = ByteRange::at(at.start(), 2);
                        return Err(cx.fail(DiagnosticKind::MalformedField, range));
                    }
                    break;
                }
                _ => return Err(cx.fail(DiagnosticKind::MalformedField, at)),
            }
        }
        if self.name.is_empty() {
            self.name.push('.');
        }
        Ok(())
    }

    /// Appends what a pointer designates. Each part must lie entirely before the previous
    /// one, so pointers only go backwards and cannot form a loop.
    fn follow(&mut self, mut target: usize, start: usize, mut wire_len: usize) -> bool {
        let mut limit = start;
        for _ in 0..MAX_JUMPS {
            let Some(prior) = self.bytes.get(..limit) else { return false };
            if target < HEADER_LEN {
                return false;
            }
            let mut position = target;
            limit = target;
            loop {
                let Some(&head) = prior.get(position) else { return false };
                position += 1;
                match head >> 6 {
                    0 if head == 0 => return true,
                    0 => {
                        let end = position + usize::from(head);
                        let Some(label) = prior.get(position..end) else { return false };
                        if !self.push_label(label, &mut wire_len) {
                            return false;
                        }
                        position = end;
                    }
                    3 => {
                        let Some(&low) = prior.get(position) else { return false };
                        target = usize::from(u16::from_be_bytes([head & 0x3F, low]));
                        break;
                    }
                    _ => return false,
                }
            }
        }
        false
    }

    /// Appends a label in presentation form (RFC 1035, 5.1): dots and backslashes that
    /// belong to it are escaped, and bytes that are not printable ASCII become `\DDD`.
    /// False if the name gets too long.
    fn push_label(&mut self, label: &[u8], wire_len: &mut usize) -> bool {
        *wire_len += 1 + label.len();
        if *wire_len > MAX_NAME {
            return false;
        }
        if !self.name.is_empty() {
            self.name.push('.');
        }
        for &byte in label {
            // Writing to a `String` cannot fail.
            let _ = match byte {
                b'.' | b'\\' => write!(self.name, "\\{}", char::from(byte)),
                b' '..=b'~' => self.name.write_char(char::from(byte)),
                _ => write!(self.name, "\\{byte:03}"),
            };
        }
        true
    }
}

/// Consumes bytes of a name; the caller emits the field.
fn take_array(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
) -> Result<([u8; 1], ByteRange), Stop> {
    let (bytes, range) = cx.take(input, 1)?;
    match bytes.try_into() {
        Ok(array) => Ok((array, range)),
        Err(_) => Err(cx.fail(DiagnosticKind::MalformedField, range)),
    }
}

fn ipv4(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
) -> Result<(), Stop> {
    let (raw, range) = cx.array::<4>(input, spec)?;
    cx.add(spec, StoredValue::Ipv4(raw.into()), range);
    Ok(())
}

fn ipv6(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
) -> Result<(), Stop> {
    let (raw, range) = cx.array::<16>(input, spec)?;
    cx.add(spec, StoredValue::Ipv6(raw.into()), range);
    Ok(())
}

/// Strings preceded by their length on one byte, up to the end of `input`.
fn strings(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
) -> Result<(), Stop> {
    while input.wire_len() > 0 {
        let ([len], _) = take_array(cx, input)?;
        raw(cx, input, spec, len.into(), StoredValue::Text)?;
    }
    Ok(())
}

fn parameter(cx: &mut DissectionContext<'_>, value: &mut Input<'_>, key: u16) -> Result<(), Stop> {
    match key {
        1 => strings(cx, value, &SVCB_ALPN),
        3 => cx.u16(value, &SVCB_PORT).map(drop),
        4 | 6 => {
            while value.wire_len() > 0 {
                if key == 4 {
                    ipv4(cx, value, &SVCB_IPV4)?;
                } else {
                    ipv6(cx, value, &SVCB_IPV6)?;
                }
            }
            Ok(())
        }
        _ => {
            let len = value.wire_len();
            opaque(cx, value, &SVCB_VALUE, len)
        }
    }
}

fn summary(scope: FieldRef<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
    let Some(FieldValue::Bool(response)) = first(scope, &FLAG_RESPONSE) else { return Ok(()) };
    let opcode = unsigned(first(scope, &OPCODE)).unwrap_or(0);
    match (opcode, response) {
        (0, false) => out.write_str("Query")?,
        (0, true) => out.write_str("Response")?,
        (_, _) => {
            crate::support::write_name(out, &OPCODE, opcode)?;
            if response {
                out.write_str(" Response")?;
            }
        }
    }
    // Multicast responses have no question: the first record says what they are about.
    let asked = unsigned(first(scope, &QUERY_TYPE)).or(unsigned(first(scope, &RECORD_TYPE)));
    if let Some(kind) = asked {
        match type_name(kind) {
            Some(name) => write!(out, " {name}")?,
            None => write!(out, " TYPE{kind}")?,
        }
    }
    if let Some(FieldValue::Str(name)) =
        first(scope, &QUERY_NAME).or_else(|| first(scope, &RECORD_NAME))
    {
        out.write_char(' ')?;
        write_text(out, name)?;
    }
    if !response {
        return Ok(());
    }
    write_result(scope, opcode, asked, out)?;
    if first(scope, &FLAG_TRUNCATED) == Some(FieldValue::Bool(true)) {
        out.write_str(" (truncated)")?;
    }
    Ok(())
}

/// Writes the error or the answers of a response.
fn write_result(
    scope: FieldRef<'_>,
    opcode: u64,
    asked: Option<u64>,
    out: &mut dyn fmt::Write,
) -> fmt::Result {
    // Without an OPT record, the header holds the whole code.
    let code = first(scope, &EXTENDED_RCODE).or_else(|| first(scope, &RCODE));
    match unsigned(code) {
        Some(0) | None => {}
        Some(code) => {
            return match rcode_name(code) {
                Some(name) => write!(out, " {name}"),
                None => write!(out, " RCODE{code}"),
            };
        }
    }
    // A truncated response does not tell whether there is an answer.
    if first(scope, &FLAG_TRUNCATED) == Some(FieldValue::Bool(true))
        && unsigned(first(scope, &ANSWER_COUNT)) == Some(0)
    {
        return Ok(());
    }
    if unsigned(first(scope, &ANSWER_COUNT)) == Some(0) && opcode == 0 {
        return out.write_str(" (no answer)");
    }
    let Some(section) = scope.children().find(|f| std::ptr::eq(f.spec(), &ANSWERS)) else {
        return Ok(());
    };
    // An address is more telling than the aliases leading to it.
    let matches = |r: &FieldRef<'_>| unsigned(first(*r, &RECORD_TYPE)) == asked;
    let direct = section.children().any(|r| matches(&r));
    let values = section
        .children()
        .filter(|r| !direct || matches(r))
        .filter_map(|r| r.children().find(|f| SUMMARY.iter().any(|s| std::ptr::eq(*s, f.spec()))));
    for (index, field) in values.take(MAX_SUMMARY_ANSWERS + 1).enumerate() {
        if index == MAX_SUMMARY_ANSWERS {
            return out.write_str(", …");
        }
        out.write_str(if index == 0 { " → " } else { ", " })?;
        write_value(out, field.value())?;
    }
    Ok(())
}

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        29 => "LOC",
        33 => "SRV",
        35 => "NAPTR",
        39 => "DNAME",
        41 => "OPT",
        43 => "DS",
        44 => "SSHFP",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        59 => "CDS",
        60 => "CDNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        _ => return None,
    })
}

fn class_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "IN",
        3 => "CH",
        4 => "HS",
        254 => "NONE",
        255 => "ANY",
        _ => return None,
    })
}

fn opcode_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Query",
        1 => "Inverse Query",
        2 => "Status",
        4 => "Notify",
        5 => "Update",
        6 => "Stateful Operation",
        _ => return None,
    })
}

fn rcode_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        11 => "DSOTYPENI",
        // Beyond 15, only with an OPT record.
        16 => "BADVERS",
        23 => "BADCOOKIE",
        _ => return None,
    })
}

fn svcb_key_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "mandatory",
        1 => "alpn",
        2 => "no-default-alpn",
        3 => "port",
        4 => "ipv4hint",
        5 => "ech",
        6 => "ipv6hint",
        7 => "dohpath",
        _ => return None,
    })
}

fn option_name(value: u64) -> Option<&'static str> {
    Some(match value {
        3 => "NSID",
        8 => "Client Subnet",
        9 => "Expire",
        10 => "Cookie",
        11 => "TCP Keepalive",
        12 => "Padding",
        15 => "Extended DNS Error",
        _ => return None,
    })
}
