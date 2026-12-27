//! Tables of `/proc/net`, and the open files of each process.

use super::{Socket, SocketKind, canonical};
use std::net::{IpAddr, SocketAddr};

/// A line of `/proc/net/{tcp,tcp6,udp,udp6}`, with the number of its socket.
fn parse(line: &str, kind: SocketKind) -> Option<(Socket, u64)> {
    let mut columns = line.split_ascii_whitespace();
    let (local, remote) = (end(columns.nth(1)?)?, end(columns.next()?)?);
    // Zero for a connection that has just ended, which belongs to nobody.
    let number = columns.nth(6)?.parse().ok().filter(|number| *number != 0)?;
    let remote = Some(remote).filter(|remote| remote.port() != 0);
    Some((Socket { kind, local, remote, program: None }, number))
}

/// `0100007F:1F90`: words of the address in the order of the machine, then the port.
fn end(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let mut bytes = Vec::with_capacity(16);
    let mut rest = address;
    while !rest.is_empty() {
        let (word, tail) = rest.split_at_checked(8)?;
        bytes.extend(u32::from_str_radix(word, 16).ok()?.to_ne_bytes());
        rest = tail;
    }
    let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(bytes) => IpAddr::from(bytes),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?),
    };
    Some(canonical(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?)))
}

#[cfg(target_os = "linux")]
pub(super) use system::State;

#[cfg(target_os = "linux")]
mod system {
    use super::{super::Program, Socket, SocketKind, parse};
    use std::{collections::HashMap, fs, io, path::Path, sync::Arc};

    #[derive(Debug, Default)]
    pub(in super::super) struct State {
        /// Owner of each socket already looked for, `None` when it is hidden or shared.
        owners: HashMap<u64, Option<Arc<Program>>>,
    }

    impl State {
        pub(in super::super) fn sockets(&mut self) -> io::Result<Vec<Socket>> {
            let mut found = Vec::new();
            for (name, kind) in [
                ("tcp", SocketKind::Tcp),
                ("tcp6", SocketKind::Tcp),
                ("udp", SocketKind::Udp),
                ("udp6", SocketKind::Udp),
            ] {
                match fs::read_to_string(format!("/proc/net/{name}")) {
                    Ok(text) => {
                        found.extend(text.lines().skip(1).filter_map(|line| parse(line, kind)));
                    }
                    // A system without IPv6.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            self.owners.retain(|number, _| found.iter().any(|(_, other)| other == number));
            // Going through every process is slow: only for sockets never seen.
            if found.iter().any(|(_, number)| !self.owners.contains_key(number)) {
                let owners = owners();
                for (_, number) in &found {
                    let owner = || owners.get(number).cloned().flatten();
                    self.owners.entry(*number).or_insert_with(owner);
                }
            }
            let sockets = found.into_iter().map(|(socket, number)| {
                let program = self.owners.get(&number).cloned().flatten();
                Socket { program, ..socket }
            });
            Ok(sockets.collect())
        }
    }

    /// Sockets held by the processes this user may look into.
    fn owners() -> HashMap<u64, Option<Arc<Program>>> {
        let mut owners: HashMap<u64, Option<Arc<Program>>> = HashMap::new();
        for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
            if !process.file_name().as_encoded_bytes().iter().all(u8::is_ascii_digit) {
                continue;
            }
            let folder = process.path();
            let mut program = None;
            for file in fs::read_dir(folder.join("fd")).into_iter().flatten().flatten() {
                let Some(number) = socket_number(&file.path()) else { continue };
                let program = program.get_or_insert_with(|| self::program(&folder)).clone();
                owners
                    .entry(number)
                    .and_modify(|known| {
                        // Inherited by another program: which one speaks is unknown.
                        if *known != program {
                            *known = None;
                        }
                    })
                    .or_insert(program);
            }
        }
        owners
    }

    /// An open socket is a link to `socket:[number]`.
    fn socket_number(file: &Path) -> Option<u64> {
        let target = fs::read_link(file).ok()?;
        target.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
    }

    fn program(folder: &Path) -> Option<Arc<Program>> {
        let path = fs::read_link(folder.join("exe")).ok()?;
        // Added by the kernel when the program was updated while running.
        let path = match path.to_str().and_then(|text| text.strip_suffix(" (deleted)")) {
            Some(text) => text.into(),
            None => path,
        };
        Program::from_path(path).map(Arc::new)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn reads_the_tables() {
        let line = "   1: 0A01A8C0:C350 01010101:01BB 01 00000000:00000000 02:000005DC 00000000  \
                    1000        0 48213 2 0000000000000000 20 4 30 10 -1";
        let (socket, number) = parse(line, SocketKind::Tcp).unwrap();
        assert_eq!(socket.local, "192.168.1.10:50000".parse().unwrap());
        assert_eq!((socket.remote, number), (Some("1.1.1.1:443".parse().unwrap()), 48213));

        let line = "  77: 00000000000000000000000001000000:14E9 \
                    00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 \
                    00000000   997        0 20211 2 0000000000000000 0";
        let (socket, number) = parse(line, SocketKind::Udp).unwrap();
        assert_eq!(socket.local, "[::1]:5353".parse().unwrap());
        assert_eq!((socket.remote, number), (None, 20211));
        // An IPv4 address in an IPv6 socket.
        let mapped = end("0000000000000000FFFF00000A01A8C0:0050");
        assert_eq!(mapped, Some("192.168.1.10:80".parse().unwrap()));
    }

    #[test]
    fn ignores_what_it_does_not_understand() {
        let ended = "0: 0A01A8C0:C350 01010101:01BB 06 0:0 03:0 0 0 0 0 3 0";
        for line in ["", "1:", "0: x y", "0: 0A01A8C0 01010101:01BB 01 0:0 0:0 0 0 0 5", ended] {
            assert!(parse(line, SocketKind::Tcp).is_none(), "{line}");
        }
        for text in ["0A01A8:0050", "0A01A8C00:0050", "é0000000:0050", "0A01A8C0:10000"] {
            assert_eq!(end(text), None, "{text}");
        }
    }
}
