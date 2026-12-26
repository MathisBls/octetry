//! Services usually found behind well-known ports.

/// Transport protocol: the same number may mean different services in each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Service usually found on a port. A hint, not a proof: any program may use any port.
pub fn port_name(transport: Transport, port: u16) -> Option<&'static str> {
    match transport {
        Transport::Tcp => tcp(port),
        Transport::Udp => udp(port),
    }
}

fn tcp(port: u16) -> Option<&'static str> {
    Some(match port {
        20 => "FTP data",
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        135 => "Microsoft RPC",
        139 => "NetBIOS",
        143 => "IMAP",
        179 => "BGP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        465 | 587 => "SMTP submission",
        515 => "LPD",
        554 => "RTSP",
        631 => "IPP",
        636 => "LDAPS",
        853 => "DNS over TLS",
        873 => "rsync",
        989 => "FTPS data",
        990 => "FTPS",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "Microsoft SQL Server",
        1521 => "Oracle Database",
        1723 => "PPTP",
        1883 => "MQTT",
        2049 => "NFS",
        3128 => "HTTP proxy",
        3306 => "MySQL",
        3389 => "RDP",
        5060 => "SIP",
        5061 => "SIPS",
        5222 => "XMPP",
        5432 => "PostgreSQL",
        5672 => "AMQP",
        5900 => "VNC",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        6443 => "Kubernetes API",
        8080 => "HTTP",
        8443 => "HTTPS",
        8883 => "MQTT over TLS",
        9092 => "Kafka",
        9100 => "JetDirect",
        9200 => "Elasticsearch",
        11211 => "memcached",
        25565 => "Minecraft",
        27017 => "MongoDB",
        _ => return None,
    })
}

fn udp(port: u16) -> Option<&'static str> {
    Some(match port {
        53 => "DNS",
        67 | 68 => "DHCP",
        69 => "TFTP",
        88 => "Kerberos",
        123 => "NTP",
        137 | 138 => "NetBIOS",
        161 | 162 => "SNMP",
        389 => "LDAP",
        443 => "HTTP/3",
        500 | 4500 => "IPsec",
        514 => "syslog",
        546 | 547 => "DHCPv6",
        853 => "DNS over QUIC",
        1194 => "OpenVPN",
        1701 => "L2TP",
        1812 | 1813 => "RADIUS",
        1900 => "SSDP",
        3389 => "RDP",
        3478 => "STUN",
        4789 => "VXLAN",
        5060 => "SIP",
        5353 => "mDNS",
        5355 => "LLMNR",
        5683 => "CoAP",
        51820 => "WireGuard",
        _ => return None,
    })
}
