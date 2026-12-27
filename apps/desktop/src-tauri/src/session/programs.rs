//! Which program is behind each conversation of a live capture.
//!
//! The system is asked regularly, and only answers for the connections that exist at that moment.
//! A shorter one stays unknown, as does one that two programs may have used.

use super::{Session, lock};
use octetry_capture::{Program, Programs, SocketKind};
use octetry_core::{Address, Timestamp};
use octetry_reassembly::{Endpoint, Transport};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PAUSE: Duration = Duration::from_millis(500);
/// Beyond this silence, the port of a conversation may already belong to another program.
const RECENT_SECONDS: i64 = 3;

/// Program of each conversation, `None` when several were seen.
#[derive(Default)]
pub(super) struct Owners(HashMap<u32, Option<Arc<Program>>>);

impl Owners {
    pub(super) fn name(&self, conversation: u32) -> Option<String> {
        self.0.get(&conversation)?.as_ref().map(|program| program.name.clone())
    }

    fn learn(&mut self, conversation: u32, program: &Arc<Program>) {
        let known = self.0.entry(conversation).or_insert_with(|| Some(program.clone()));
        if known.as_ref().is_some_and(|known| known != program) {
            *known = None;
        }
    }
}

/// A conversation seen from this computer.
struct Exchange {
    id: u32,
    kind: SocketKind,
    local: SocketAddr,
    remote: SocketAddr,
}

impl Session {
    /// Name of the program behind a conversation, if it is known for sure.
    pub(super) fn program(&self, conversation: u32) -> Option<String> {
        lock(&self.live.as_ref()?.owners).name(conversation)
    }

    /// Asks the system until the capture ends.
    pub(super) fn watch_programs(&self) {
        let Some(live) = &self.live else { return };
        let mut programs = Programs::default();
        while !live.written.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire) {
            // A system that does not answer now will not answer later: everything stays unknown.
            let Ok(sockets) = programs.look() else { return };
            let recent = self.recent_exchanges(&live.addresses);
            let mut owners = lock(&live.owners);
            for exchange in recent {
                let owner = sockets.owner(exchange.kind, exchange.local, exchange.remote);
                if let Some(program) = owner {
                    owners.learn(exchange.id, program);
                }
            }
            drop(owners);
            thread::sleep(PAUSE);
        }
    }

    fn recent_exchanges(&self, local: &[IpAddr]) -> Vec<Exchange> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let data = self.data();
        let conversations = data.conversations.conversations().iter();
        let recent = conversations.filter(|c| is_recent(c.last_seen, now));
        let exchanges = recent.filter_map(|conversation| {
            let kind = match conversation.transport {
                Transport::TCP => SocketKind::Tcp,
                Transport::UDP => SocketKind::Udp,
                _ => return None,
            };
            let client = socket(conversation.sender(conversation.initiator))?;
            let server = socket(conversation.sender(conversation.initiator.reverse()))?;
            // Between two programs of this computer, the client is the one that is shown.
            let (local, remote) = if local.contains(&client.ip()) {
                (client, server)
            } else if local.contains(&server.ip()) {
                (server, client)
            } else {
                return None;
            };
            Some(Exchange { id: conversation.id.0, kind, local, remote })
        });
        exchanges.collect()
    }
}

fn is_recent(last_seen: Timestamp, now: i64) -> bool {
    now.saturating_sub(last_seen.secs).abs() <= RECENT_SECONDS
}

fn socket(Endpoint { address, port }: Endpoint) -> Option<SocketAddr> {
    let ip: IpAddr = match address {
        Address::Ipv4(ip) => ip.into(),
        Address::Ipv6(ip) => ip.into(),
        Address::Mac(_) => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_programs_make_an_unknown_one() {
        let program = |name: &str| Arc::new(Program { name: name.into(), path: None });
        let mut owners = Owners::default();
        assert_eq!(owners.name(1), None);
        owners.learn(1, &program("browser"));
        owners.learn(1, &program("browser"));
        assert_eq!(owners.name(1).as_deref(), Some("browser"));
        owners.learn(1, &program("game"));
        owners.learn(1, &program("browser"));
        assert_eq!((owners.name(1), owners.name(2)), (None, None));
    }

    #[test]
    fn an_old_conversation_is_left_alone() {
        let at = |secs| Timestamp { secs, nanos: 0 };
        assert!(is_recent(at(100), 102) && is_recent(at(101), 100));
        assert!(!is_recent(at(100), 104) && !is_recent(at(i64::MIN), 0));
    }
}
