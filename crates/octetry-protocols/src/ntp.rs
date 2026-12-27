//! NTP header (RFC 5905 section 7.3).

use crate::support::unsigned;
use octetry_core::{
    Base, ByteRange, DissectionContext, Dissector, FieldKind, FieldSpec, Input, LayerView, Next,
    OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue, Timestamp,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
/// Seconds from 1900, where NTP starts, to 1970.
const TO_1970: i64 = 2_208_988_800;
/// Length of an era: the seconds of a timestamp have 32 bits.
const ERA: i64 = 1 << 32;

/// Leap indicator.
pub static LEAP: FieldSpec =
    FieldSpec::new("ntp.flags.li", "Leap Indicator", DEC).with_names(leap_name);
/// Version.
pub static VERSION: FieldSpec = FieldSpec::new("ntp.flags.vn", "Version", DEC);
/// Mode.
pub static MODE: FieldSpec = FieldSpec::new("ntp.flags.mode", "Mode", DEC).with_names(mode_name);
/// Distance to a reference clock.
pub static STRATUM: FieldSpec =
    FieldSpec::new("ntp.stratum", "Stratum", DEC).with_names(stratum_name);
/// Longest interval between messages, as a power of two.
pub static POLL: FieldSpec =
    FieldSpec::new("ntp.ppoll", "Poll Exponent (seconds)", FieldKind::Signed);
/// Precision of the clock, as a power of two.
pub static PRECISION: FieldSpec =
    FieldSpec::new("ntp.precision", "Precision Exponent (seconds)", FieldKind::Signed);
/// Round trip to the reference clock.
pub static ROOT_DELAY: FieldSpec =
    FieldSpec::new("ntp.rootdelay", "Root Delay (microseconds)", DEC);
/// Largest error relative to the reference clock.
pub static ROOT_DISPERSION: FieldSpec =
    FieldSpec::new("ntp.rootdispersion", "Root Dispersion (microseconds)", DEC);
/// Reference clock, or the server followed.
pub static REFERENCE_ID: FieldSpec = FieldSpec::new("ntp.refid", "Reference ID", FieldKind::Bytes);
/// Four-letter code of a reference clock or of a refusal.
pub static REFERENCE_CODE: FieldSpec =
    FieldSpec::new("ntp.refid.code", "Reference Code", FieldKind::Text);
/// Last time the clock was set.
pub static REFERENCE_TIME: FieldSpec =
    FieldSpec::new("ntp.reftime", "Reference Time", FieldKind::Timestamp);
/// Departure of the request, copied by the server.
pub static ORIGIN_TIME: FieldSpec = FieldSpec::new("ntp.org", "Origin Time", FieldKind::Timestamp);
/// Arrival of the request.
pub static RECEIVE_TIME: FieldSpec =
    FieldSpec::new("ntp.rec", "Receive Time", FieldKind::Timestamp);
/// Departure of this message.
pub static TRANSMIT_TIME: FieldSpec =
    FieldSpec::new("ntp.xmt", "Transmit Time", FieldKind::Timestamp);

/// Protocol description.
pub static NTP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ntp", "Network Time Protocol", FieldKind::Protocol),
    short_name: "NTP",
    fields: &[
        &LEAP,
        &VERSION,
        &MODE,
        &STRATUM,
        &POLL,
        &PRECISION,
        &ROOT_DELAY,
        &ROOT_DISPERSION,
        &REFERENCE_ID,
        &REFERENCE_CODE,
        &REFERENCE_TIME,
        &ORIGIN_TIME,
        &RECEIVE_TIME,
        &TRANSMIT_TIME,
    ],
};

fn leap_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "No warning",
        1 => "Last minute has 61 seconds",
        2 => "Last minute has 59 seconds",
        3 => "Clock not synchronized",
        _ => return None,
    })
}

fn mode_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Symmetric active",
        2 => "Symmetric passive",
        3 => "Client",
        4 => "Server",
        5 => "Broadcast",
        6 => "Control message",
        7 => "Private use",
        _ => return None,
    })
}

fn stratum_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Unspecified",
        1 => "Primary server",
        2..=15 => "Secondary server",
        16 => "Unsynchronized",
        _ => return None,
    })
}

/// NTP dissector.
pub struct Ntp;

impl Dissector for Ntp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&NTP)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        // Versions 1 to 4 exist. Mode 0 is reserved.
        input.captured().first().is_some_and(|b| (1..=4).contains(&(b >> 3 & 7)) && b & 7 != 0)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let ([flags], range) = cx.array(&mut input, &MODE)?;
        for (field, value) in [(&LEAP, flags >> 6), (&VERSION, flags >> 3 & 7), (&MODE, flags & 7)]
        {
            cx.add(field, StoredValue::Unsigned(value.into()), range);
        }
        if flags & 7 >= 6 {
            // Control and private messages have another format.
            return Ok(Next::Opaque(OpaqueReason::Unsupported, input));
        }
        let stratum = cx.u8(&mut input, &STRATUM)?;
        for field in [&POLL, &PRECISION] {
            let (raw, range) = cx.array(&mut input, field)?;
            cx.add(field, StoredValue::Signed(i8::from_be_bytes(raw).into()), range);
        }
        for field in [&ROOT_DELAY, &ROOT_DISPERSION] {
            let (raw, range) = cx.array(&mut input, field)?;
            // 16 bits of seconds, 16 bits of fraction.
            let micros = (u64::from(u32::from_be_bytes(raw)) * 1_000_000) >> 16;
            cx.add(field, StoredValue::Unsigned(micros), range);
        }
        let (id, range) = cx.array::<4>(&mut input, &REFERENCE_ID)?;
        cx.group(&REFERENCE_ID, StoredValue::Bytes(range), range, |cx| {
            // Above, it depends on the address of the server followed.
            let letters = id.iter().take_while(|b| b.is_ascii_graphic()).count();
            let is_code = letters > 0 && id.iter().skip(letters).all(|b| *b == 0);
            if stratum <= 1 && is_code {
                let len = u32::try_from(letters).unwrap_or(0);
                let range = ByteRange::at(range.start(), len);
                cx.add(&REFERENCE_CODE, StoredValue::Text(range), range);
            }
        });
        for field in [&REFERENCE_TIME, &ORIGIN_TIME, &RECEIVE_TIME, &TRANSMIT_TIME] {
            let (raw, range) = cx.array::<8>(&mut input, field)?;
            // Zero stands for an unknown time.
            let value = time(u64::from_be_bytes(raw));
            cx.add(field, value.map_or(StoredValue::Unavailable, StoredValue::Timestamp), range);
        }
        // Extension fields and authentication code.
        Ok(if input.wire_len() == 0 { Next::Done } else { Next::Opaque(OpaqueReason::Data, input) })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let Some(version) = unsigned(layer.get(&VERSION)) {
            write!(out, "Version {version}")?;
        }
        if let Some(name) = unsigned(layer.get(&MODE)).and_then(mode_name) {
            write!(out, ", {name}")?;
        }
        match unsigned(layer.get(&STRATUM)) {
            Some(stratum @ 1..) => write!(out, ", stratum {stratum}"),
            _ => Ok(()),
        }
    }
}

/// Seconds and fraction, 32 bits each. The era is not in the packet: like RFC 4330 section 3,
/// a first bit set means 1968 to 2036, and a clear one 2036 to 2104.
fn time(value: u64) -> Option<Timestamp> {
    if value == 0 {
        return None;
    }
    let seconds = i64::try_from(value >> 32).ok()?;
    let era = if value >> 63 == 1 { 0 } else { ERA };
    let nanos = u32::try_from(((value & 0xFFFF_FFFF) * 1_000_000_000) >> 32).ok()?;
    Some(Timestamp { secs: seconds + era - TO_1970, nanos })
}
