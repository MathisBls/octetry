//! Tables of the IP Helper library.

use super::{Program, Socket, SocketKind, canonical};
use std::{
    collections::HashMap,
    ffi::{OsString, c_void},
    io,
    net::{IpAddr, SocketAddr},
    os::windows::ffi::OsStringExt,
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    },
};

/// The process that stands for the system itself.
const SYSTEM: u32 = 4;
/// Longest path of Windows, in UTF-16 units.
const MAX_PATH: usize = 32_768;

#[derive(Debug, Default)]
pub(super) struct State {
    names: HashMap<u32, Option<Arc<Program>>>,
}

impl State {
    pub(super) fn sockets(&mut self) -> io::Result<Vec<Socket>> {
        let mut found = Vec::new();
        for kind in [SocketKind::Tcp, SocketKind::Udp] {
            for is_ipv6 in [false, true] {
                found.extend(rows(&table(kind, is_ipv6)?, kind, is_ipv6));
            }
        }
        // Windows gives the number of an ended process to another one.
        self.names.retain(|process, _| found.iter().any(|row| row.process == *process));
        let sockets = found.into_iter().map(|row| {
            let name = self.names.entry(row.process);
            let program = name.or_insert_with(|| program(row.process).map(Arc::new)).clone();
            Socket { kind: row.kind, local: row.local, remote: row.remote, program }
        });
        Ok(sockets.collect())
    }
}

/// Reads a table as 32-bit words: a count, then rows made of such words only.
fn table(kind: SocketKind, is_ipv6: bool) -> io::Result<Vec<u32>> {
    let family = u32::from(if is_ipv6 { AF_INET6 } else { AF_INET });
    let mut words: Vec<u32> = vec![0; 4096];
    // The table may grow between two calls.
    for _ in 0..8 {
        let mut size = u32::try_from(words.len() * 4).unwrap_or(u32::MAX);
        let to = words.as_mut_ptr().cast::<c_void>();
        let result = match kind {
            // SAFETY: `to` is valid for writes of `size` bytes and aligned for 32-bit words,
            // the strictest alignment in these tables.
            SocketKind::Tcp => unsafe {
                GetExtendedTcpTable(to, &mut size, 0, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
            },
            // SAFETY: as above.
            SocketKind::Udp => unsafe {
                GetExtendedUdpTable(to, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
            },
        };
        match result {
            NO_ERROR => return Ok(words),
            ERROR_INSUFFICIENT_BUFFER => {
                let needed = usize::try_from(size).unwrap_or(usize::MAX);
                words.resize(needed.div_ceil(4).saturating_add(1024), 0);
            }
            code => return Err(io::Error::from_raw_os_error(code.cast_signed())),
        }
    }
    Err(io::Error::other("the list of connections keeps growing"))
}

struct Row {
    kind: SocketKind,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    process: u32,
}

fn rows(words: &[u32], kind: SocketKind, is_ipv6: bool) -> Vec<Row> {
    let Some((count, rows)) = words.split_first() else { return Vec::new() };
    let size = match (kind, is_ipv6) {
        (SocketKind::Tcp, false) => 6,
        (SocketKind::Tcp, true) => 14,
        (SocketKind::Udp, false) => 3,
        (SocketKind::Udp, true) => 7,
    };
    let count = usize::try_from(*count).unwrap_or(usize::MAX);
    let row = |row: &[u32]| {
        let (local, remote, process) = match *row {
            // MIB_TCPROW_OWNER_PID: state, then both ends.
            [_, a, port, b, remote_port, process] => {
                (end(&[a], port)?, Some(end(&[b], remote_port)?), process)
            }
            // MIB_TCP6ROW_OWNER_PID: both ends with their scope, then the state.
            [a, b, c, d, _, port, e, f, g, h, _, remote_port, _, process] => {
                (end(&[a, b, c, d], port)?, Some(end(&[e, f, g, h], remote_port)?), process)
            }
            // MIB_UDPROW_OWNER_PID, then MIB_UDP6ROW_OWNER_PID.
            [a, port, process] => (end(&[a], port)?, None, process),
            [a, b, c, d, _, port, process] => (end(&[a, b, c, d], port)?, None, process),
            _ => return None,
        };
        // A connection that has just ended belongs to nobody.
        (process != 0).then_some(Row { kind, local, remote, process })
    };
    rows.chunks_exact(size).take(count).filter_map(row).collect()
}

/// Addresses and ports are in the order of the network.
fn end(address: &[u32], port: u32) -> Option<SocketAddr> {
    let bytes: Vec<u8> = address.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(bytes) => IpAddr::from(bytes),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?),
    };
    let [high, low, ..] = port.to_ne_bytes();
    Some(canonical(SocketAddr::new(ip, u16::from_be_bytes([high, low]))))
}

fn program(process: u32) -> Option<Program> {
    if process == SYSTEM {
        return Some(Program { name: "System".into(), path: None });
    }
    // SAFETY: no pointer is given. A null result is checked.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process) };
    if ptr::eq(handle, ptr::null()) {
        return None;
    }
    let mut path = vec![0u16; MAX_PATH];
    let mut len = u32::try_from(path.len()).unwrap_or(0);
    // SAFETY: `handle` is open, and `path` is valid for writes of `len` units.
    let is_known = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut len)
    } != 0;
    // SAFETY: `handle` is open and not used afterwards.
    unsafe { CloseHandle(handle) };
    let path = path.get(..usize::try_from(len).ok()?).filter(|_| is_known)?;
    Program::from_path(OsString::from_wide(path).into())
}
