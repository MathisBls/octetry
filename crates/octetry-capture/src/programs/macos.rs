//! Output of `lsof`, which comes with macOS.

use super::{Program, Socket, SocketKind, canonical};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

/// One field per line: `p` and `c` start a process, `f` starts a file, then `t` is the IP version,
/// `P` the protocol and `n` both ends.
fn parse(text: &str) -> Vec<Socket> {
    let mut sockets = Vec::new();
    let mut program = None;
    let mut is_ipv6 = false;
    let mut kind = None;
    for line in text.lines() {
        let mut chars = line.chars();
        let field = chars.next();
        let value = chars.as_str();
        match field {
            Some('p') => program = None,
            Some('c') => program = Some(Arc::new(Program { name: unescaped(value), path: None })),
            Some('f') => (is_ipv6, kind) = (false, None),
            Some('t') => is_ipv6 = value == "IPv6",
            Some('P') => {
                kind = match value {
                    "TCP" => Some(SocketKind::Tcp),
                    "UDP" => Some(SocketKind::Udp),
                    _ => None,
                }
            }
            Some('n') => {
                let (local, remote) = match value.split_once("->") {
                    Some((local, remote)) => (local, Some(remote)),
                    None => (value, None),
                };
                let remote = remote.map(|text| end(text, is_ipv6));
                // An end that cannot be read must not look like a missing one.
                if let (Some(kind), Some(local), None | Some(Some(_))) =
                    (kind, end(local, is_ipv6), remote)
                {
                    let (remote, program) = (remote.flatten(), program.clone());
                    sockets.push(Socket { kind, local, remote, program });
                }
            }
            _ => {}
        }
    }
    sockets
}

/// `10.0.0.1:443`, `[::1]:443` or `*:443`.
fn end(text: &str, is_ipv6: bool) -> Option<SocketAddr> {
    let Some(port) = text.strip_prefix("*:") else { return text.parse().ok().map(canonical) };
    let ip: IpAddr =
        if is_ipv6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
    Some(SocketAddr::new(ip, port.parse().ok()?))
}

/// `lsof` writes a space as `\x20`.
fn unescaped(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("\\x") {
        bytes.extend(before.as_bytes());
        match after.split_at_checked(2) {
            Some((digits, tail)) if digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
                bytes.push(u8::from_str_radix(digits, 16).unwrap_or(b'?'));
                rest = tail;
            }
            _ => {
                bytes.extend(b"\\x");
                rest = after;
            }
        }
    }
    bytes.extend(rest.as_bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub(super) struct State;

#[cfg(target_os = "macos")]
impl State {
    #[expect(clippy::unused_self, reason = "the other systems remember names")]
    pub(super) fn sockets(&mut self) -> std::io::Result<Vec<Socket>> {
        // No name lookup (-n, -P), no cut in program names (+c 0), no warnings (-w).
        let output = std::process::Command::new("/usr/sbin/lsof")
            .args(["-w", "-n", "-P", "+c", "0", "-i", "-F", "pcftPn"])
            .stdin(std::process::Stdio::null())
            .output()?;
        // Its status is also a failure when there is just nothing to list.
        Ok(parse(&String::from_utf8_lossy(&output.stdout)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    fn reads_the_list() {
        let text = "p512\ncGoogle\\x20Chrome\\x20Helper\nf21\ntIPv4\nPTCP\n\
                    n192.168.1.10:50000->1.1.1.1:443\nf22\ntIPv6\nPUDP\nn*:5353\n\
                    p600\ncmDNSResponder\nf6\ntIPv6\nPTCP\nn[::1]:80->[::1]:50001\n\
                    f7\ntIPv4\nPUDP\nn*:*\nf8\ntIPv4\nPTCP\nn10.0.0.1:1->?\nf9\nn*:9\n";
        let sockets = parse(text);
        let shown: Vec<_> = sockets
            .iter()
            .map(|s| {
                let remote = s.remote.map(|r| r.to_string()).unwrap_or_default();
                format!("{} {:?} {} {remote}", s.program.as_ref().unwrap().name, s.kind, s.local)
            })
            .collect();
        assert_eq!(
            shown,
            [
                "Google Chrome Helper Tcp 192.168.1.10:50000 1.1.1.1:443",
                "Google Chrome Helper Udp [::]:5353 ",
                "mDNSResponder Tcp [::1]:80 [::1]:50001",
            ]
        );
    }

    #[test]
    fn names_with_odd_characters() {
        assert_eq!(unescaped("caf\\xc3\\xa9\\x"), "café\\x");
        assert_eq!(unescaped("a\\xzz\\x+1b"), "a\\xzz\\x+1b");
    }
}
