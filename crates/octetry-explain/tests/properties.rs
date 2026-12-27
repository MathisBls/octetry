//! No input makes an explanation panic or come out empty.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    ByteRange, Detail, Dissection, DissectionContext, Dissector, Engine, FieldKind, FieldSpec,
    Input, LayerView, Next, ProtocolId, ProtocolSpec, RegistryBuilder, ResourceLimits, Route, Stop,
    StoredValue,
};
use octetry_explain::{Lang, diagnostic_help, diagnostic_title, headline, summary};
use octetry_protocols::register_all;
use octetry_testkit::{Ipv4Builder, ethernet, packet, tcp, udp};
use proptest::{collection::vec, prelude::*};
use std::fmt;

/// Link types from here on lead to `CHAOS`, one per protocol name.
const CHAOS_LINK: u16 = 1000;

/// Chooses fields and values, of any type, from the packet bytes.
struct Chaos(&'static ProtocolSpec);

impl Dissector for Chaos {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(self.0)
    }
    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        // Few fields per layer, so that several layers fit in a packet.
        for _ in 0..12 {
            let [field, kind, value, ..] = *input.captured() else { break };
            let (_, range) = cx.take(&mut input, 3)?;
            let spec = self.0.fields[usize::from(field) % self.0.fields.len()];
            let stored = match kind % 9 {
                0 => StoredValue::Unsigned(u64::MAX - u64::from(value)),
                1 => StoredValue::Bool(value & 1 == 1),
                2 => StoredValue::Ipv4([value; 4].into()),
                3 => StoredValue::Ipv6([value; 16].into()),
                4 => StoredValue::Mac([value; 6]),
                5 => StoredValue::Text(range),
                6 => StoredValue::Bytes(ByteRange::at(range.start(), u32::from(value))),
                _ => StoredValue::Unsigned(value.into()),
            };
            cx.add(spec, stored, range);
        }
        let route = Route::LinkType(CHAOS_LINK + u16::try_from(input.offset() % 33).unwrap());
        Ok(Next::Guess([route; 2], input))
    }
    fn write_info(&self, _: LayerView<'_>, _: &mut dyn fmt::Write) -> fmt::Result {
        Ok(())
    }
}

macro_rules! specs {
    ($($name:literal)*) => { &[$({
        static SPEC: FieldSpec = FieldSpec::new($name, "", FieldKind::Group);
        &SPEC
    }),*] };
}

/// Every name that `summary` and `headline` read.
static FIELDS: &[&FieldSpec] = specs!(
    "eth.src" "eth.dst" "eth.type" "ip.src" "ip.dst" "ip.proto" "ip.frag_offset" "ip.flags.mf"
    "ipv6.src" "ipv6.dst" "ipv6.nxt" "ipv6.fraghdr.offset" "ipv6.fraghdr.more"
    "arp.opcode" "arp.src.hw_mac" "arp.src.proto_ipv4" "arp.dst.proto_ipv4"
    "icmp.type" "icmp.code" "icmpv6.type" "icmpv6.code"
    "icmpv6.nd.ns.target_address" "icmpv6.nd.na.target_address"
    "tcp.srcport" "tcp.dstport" "tcp.flags" "tcp.len" "udp.srcport" "udp.dstport" "udp.length"
    "dns.flags.response" "dns.flags.opcode" "dns.flags.rcode" "dns.count.answers" "dns.qry.name"
    "dns.qry.type" "dns.a" "dns.aaaa" "dns.message" "dns.answers" "dns.resp.name"
    "dns.flags.truncated" "dns.rcode.extended"
    "dhcp.option.dhcp" "dhcp.hw.mac_addr" "dhcp.ip.your" "dhcp.option.requested_ip_address"
    "dhcp.option.dhcp_server_id" "dhcp.ip.relay"
    "http.request.method" "http.request.uri" "http.host" "http.response.code"
    "http.response.phrase"
    "tls.record.content_type" "tls.alert_message.desc" "tls.handshake.type" "tls.handshake.extensions_server_name"
    "tls.handshake.extension.type"
    "quic.version" "quic.long.packet_type"
    "ntp.flags.mode" "ntp.flags.li" "ntp.stratum" "ntp.refid.code"
    "igmp.type" "igmp.maddr" "igmp.num_grp_recs" "igmp.num_src" "igmp.record_type"
    "lldp.tlv.system.name" "lldp.time_to_live" "lldp.port.id" "lldp.port.id.mac"
    "ssdp.response.code" "ssdp.method" "ssdp.st" "ssdp.nt" "ssdp.nts"
    "wg.type" "wg.keepalive" "vxlan.vni" "gre.proto"
    "ftp.line" "smtp.line" "pop.line" "imap.line" "ftp.request.command" "ftp.request.arg" "ftp.response.status" "ftp.response.text" "smtp.request.command" "smtp.request.arg" "smtp.response.status" "smtp.response.text" "pop.request.command" "pop.request.arg" "pop.response.status" "pop.response.text" "imap.request.command" "imap.request.arg" "imap.response.status" "imap.response.text"
    "ssh.message_code" "ssh.protocol"
    "mqtt.clientid" "mqtt.conack.val" "mqtt.conflag.passwd" "mqtt.msgtype" "mqtt.topic" "rtp.ssrc" "sip.method" "sip.reason" "sip.status_code" "sip.to" "smb2.cmd" "smb2.flags.response" "smb2.message" "smb2.nt_status" "smb2.protocol_id" "snmp.pdu" "snmp.version" "stp.flags.tc" "stp.root.cost" "stp.root.hw" "stp.type" "stun.att.error" "stun.att.ipv4" "stun.att.ipv6" "stun.type.class" "stun.type.method"
);

const PROTOCOLS: [&str; 33] = [
    "eth", "ip", "ipv6", "arp", "icmp", "icmpv6", "tcp", "udp", "dns", "dhcp", "http", "tls",
    "quic", "ntp", "igmp", "lldp", "ssdp", "wg", "vxlan", "gre", "ftp", "smtp", "pop", "imap",
    "ssh", "stun", "rtp", "sip", "smb2", "mqtt", "snmp", "stp", "llc",
];

fn engine(limits: ResourceLimits) -> Engine {
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder).unwrap();
    for (link, name) in (CHAOS_LINK..).zip(PROTOCOLS) {
        let spec: &'static ProtocolSpec = Box::leak(Box::new(ProtocolSpec {
            root: FieldSpec::new(name, "", FieldKind::Protocol),
            short_name: name,
            fields: FIELDS,
        }));
        builder.register(Box::leak(Box::new(Chaos(spec))), &[Route::LinkType(link)]).unwrap();
    }
    Engine::new(builder.build(), limits)
}

fn check(engine: &Engine, data: &[u8], original_len: u32, link: u16) {
    let mut out = Dissection::default();
    for detail in [Detail::Fields, Detail::Layers] {
        let view = engine.dissect(packet(data, original_len, link), detail, &mut out);
        for lang in Lang::ALL {
            let text = summary(view, lang);
            assert!(text.ends_with('.') && text.len() < 2000, "{text}");
            assert!(!text.chars().any(char::is_control), "{text}");
            // Beyond 60 only for the longest addresses and numbers.
            let text = headline(view, lang);
            assert!((4..=80).contains(&text.chars().count()), "{text}");
            assert!(!text.chars().any(char::is_control), "{text}");
            for diagnostic in view.dissection().diagnostics() {
                assert!(diagnostic_help(&diagnostic.kind, lang).ends_with('.'));
                assert!(!diagnostic_title(&diagnostic.kind, lang).is_empty());
            }
        }
    }
}

/// Plausible frames, which reach deeper than random bytes.
fn frames() -> impl Strategy<Value = Vec<u8>> {
    let ports = (
        any::<u16>(),
        prop_oneof![
            Just(53u16),
            Just(67),
            Just(80),
            Just(123),
            Just(443),
            Just(1900),
            Just(4789),
            Just(51820)
        ],
    );
    (any::<bool>(), any::<u16>(), ports, any::<u16>(), vec(any::<u8>(), 0..80)).prop_map(
        |(is_tcp, fragment, (src, dst), flags, payload)| {
            let (protocol, transport) = if is_tcp {
                (6, tcp(src, dst, flags & 0x1FF, &[], &payload))
            } else {
                (17, udp(src, dst, &payload))
            };
            let mut ip = Ipv4Builder::new(protocol, [1; 4], [2; 4]);
            ip.fragment = if fragment & 1 == 0 { 0 } else { fragment };
            ethernet(0x0800, &ip.build(&transport))
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1000, ..ProptestConfig::default() })]

    #[test]
    fn random_bytes(
        link in prop_oneof![Just(1u16), CHAOS_LINK..CHAOS_LINK + 33],
        data in vec(any::<u8>(), 0..400),
        original_len in any::<u32>(),
    ) {
        thread_local!(static ENGINE: Engine = engine(ResourceLimits::default()));
        ENGINE.with(|engine| check(engine, &data, original_len, link));
    }

    #[test]
    fn damaged_frames(
        mut data in frames(),
        patch in (any::<prop::sample::Index>(), any::<u8>()),
        cut in prop::option::of(any::<prop::sample::Index>()),
        tight in any::<bool>(),
    ) {
        thread_local! {
            static NORMAL: Engine = engine(ResourceLimits::default());
            static TIGHT: Engine = engine(ResourceLimits {
                max_layers: 3, max_depth: 2, max_fields: 30, max_diagnostics: 2,
            });
        }
        let original_len = u32::try_from(data.len()).unwrap();
        let index = patch.0.index(data.len());
        data[index] = patch.1;
        if let Some(cut) = cut {
            data.truncate(cut.index(data.len()));
        }
        if tight { &TIGHT } else { &NORMAL }.with(|e| check(e, &data, original_len, 1));
    }
}
