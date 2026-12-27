//! Which program owns a connection, as the system tells it at one moment.
//!
//! The system only knows the connections that exist when it is asked, and may hide those of other
//! users. Whatever is missing or ambiguous is unknown: nothing is deduced from ports or addresses.

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(windows)]
#[allow(unsafe_code, reason = "calls the system")]
mod windows;

#[cfg(target_os = "linux")]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;
#[cfg(windows)]
use windows as system;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

/// A program of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Name of its file, without `.exe`.
    pub name: String,
    /// Its file, when the system tells it.
    pub path: Option<PathBuf>,
}

#[cfg(any(windows, target_os = "linux", test))]
impl Program {
    fn from_path(path: PathBuf) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().into_owned();
        let is_exe = name.len() > 4 && name.to_ascii_lowercase().ends_with(".exe");
        let name = if is_exe { name.get(..name.len() - 4)?.to_owned() } else { name };
        Some(Self { name, path: Some(path) })
    }
}

/// Protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Socket {
    kind: SocketKind,
    local: SocketAddr,
    /// Always known for a TCP connection, rarely for UDP.
    remote: Option<SocketAddr>,
    program: Option<Arc<Program>>,
}

/// Sockets of this computer at one moment.
#[derive(Debug, Default)]
pub struct Sockets(Vec<Socket>);

impl Sockets {
    /// The program that owns the `local` end of an exchange with `remote`.
    pub fn owner(
        &self,
        kind: SocketKind,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<&Arc<Program>> {
        let (local, remote) = (canonical(local), canonical(remote));
        // How precisely a socket fits, the lowest first.
        let rank = |socket: &Socket| {
            if socket.kind != kind || socket.local.port() != local.port() {
                return None;
            }
            match socket.remote {
                Some(known) if known != remote => return None,
                None if kind == SocketKind::Tcp => return None,
                _ => {}
            }
            match socket.local.ip() {
                ip if ip == local.ip() => Some(0),
                ip if !ip.is_unspecified() => None,
                ip if ip.is_ipv4() == local.is_ipv4() => Some(1),
                // A socket on every IPv6 address usually receives IPv4 too.
                IpAddr::V6(_) => Some(2),
                IpAddr::V4(_) => None,
            }
        };
        let best = self.0.iter().filter_map(rank).min()?;
        let mut owners = self.0.iter().filter(|socket| rank(socket) == Some(best));
        let owner = owners.next()?.program.as_ref()?;
        // Several programs may share a port.
        owners.all(|socket| socket.program.as_ref() == Some(owner)).then_some(owner)
    }
}

/// IPv4 addresses written as IPv6 come back to IPv4.
fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// Asks the system, and remembers the names of the programs between two looks.
#[derive(Debug, Default)]
pub struct Programs {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    state: system::State,
}

impl Programs {
    /// Lists the sockets that exist now.
    pub fn look(&mut self) -> io::Result<Sockets> {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        return self.state.sockets().map(Sockets);
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn program(name: &str) -> Option<Arc<Program>> {
        Some(Arc::new(Program { name: name.into(), path: None }))
    }

    fn socket(kind: SocketKind, local: &str, remote: Option<&str>, name: &str) -> Socket {
        Socket {
            kind,
            local: local.parse().unwrap(),
            remote: remote.map(|text| text.parse().unwrap()),
            program: if name.is_empty() { None } else { program(name) },
        }
    }

    fn owner(sockets: &Sockets, kind: SocketKind, local: &str, remote: &str) -> Option<String> {
        let found = sockets.owner(kind, local.parse().unwrap(), remote.parse().unwrap());
        found.map(|program| program.name.clone())
    }

    #[test]
    fn tcp_needs_both_ends() {
        use SocketKind::{Tcp, Udp};
        let sockets = Sockets(vec![
            socket(Tcp, "0.0.0.0:5000", None, "server"),
            socket(Tcp, "10.0.0.1:5000", Some("1.1.1.1:443"), "browser"),
            socket(Tcp, "10.0.0.1:5001", Some("1.1.1.1:443"), ""),
        ]);
        let find = |kind, local, remote| owner(&sockets, kind, local, remote);
        assert_eq!(find(Tcp, "10.0.0.1:5000", "1.1.1.1:443").as_deref(), Some("browser"));
        assert_eq!(find(Tcp, "[::ffff:10.0.0.1]:5000", "1.1.1.1:443").as_deref(), Some("browser"));
        assert_eq!(find(Tcp, "10.0.0.1:5000", "1.1.1.1:80"), None);
        assert_eq!(find(Tcp, "10.0.0.1:5001", "1.1.1.1:443"), None);
        assert_eq!(find(Udp, "10.0.0.1:5000", "1.1.1.1:443"), None);
    }

    #[test]
    fn udp_takes_the_most_precise_socket() {
        use SocketKind::Udp;
        let sockets = Sockets(vec![
            socket(Udp, "[::]:6000", None, "both"),
            socket(Udp, "0.0.0.0:6001", None, "every address"),
            socket(Udp, "10.0.0.1:6001", None, "one address"),
            socket(Udp, "0.0.0.0:5353", None, "browser"),
            socket(Udp, "0.0.0.0:5353", None, "music"),
            socket(Udp, "0.0.0.0:6002", None, "twice"),
            socket(Udp, "0.0.0.0:6002", None, "twice"),
            socket(Udp, "10.0.0.1:6003", Some("9.9.9.9:53"), "connected"),
        ]);
        let find = |local| owner(&sockets, Udp, local, "9.9.9.9:443");
        assert_eq!(find("10.0.0.1:6000").as_deref(), Some("both"));
        assert_eq!(find("10.0.0.1:6001").as_deref(), Some("one address"));
        assert_eq!(find("10.0.0.2:6001").as_deref(), Some("every address"));
        assert_eq!(find("10.0.0.1:6002").as_deref(), Some("twice"));
        // Shared by two programs, connected elsewhere, unknown.
        for unknown in ["10.0.0.1:5353", "10.0.0.1:6003", "10.0.0.1:6004", "[2001:db8::1]:6001"] {
            assert_eq!(find(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn names_come_from_the_file() {
        let name = |path: &str| Program::from_path(path.into()).map(|program| program.name);
        assert_eq!(name("/opt/Discord.EXE").as_deref(), Some("Discord"));
        assert_eq!(name("/usr/bin/curl").as_deref(), Some("curl"));
        assert_eq!(name("/usr/bin/.exe").as_deref(), Some(".exe"));
        assert_eq!(name("/"), None);
    }

    /// Asks the real system about the sockets of this test.
    #[test]
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn finds_this_very_program() {
        let expected = std::env::current_exe().unwrap();
        let expected = Program::from_path(expected).unwrap().name;
        let mut programs = Programs::default();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            // A machine without IPv6 has nothing to show for it.
            let Ok(listener) = TcpListener::bind(address) else { continue };
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let datagrams = UdpSocket::bind(address).unwrap();
            let sockets = programs.look().unwrap();
            let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
            let found = [
                sockets.owner(SocketKind::Tcp, local, remote),
                sockets.owner(SocketKind::Udp, datagrams.local_addr().unwrap(), remote),
            ];
            for program in found {
                let name = &program.expect("known").name;
                // Some systems cut long names.
                assert!(name.len() >= 9 && expected.starts_with(name.as_str()), "{name}");
            }
        }
    }
}
