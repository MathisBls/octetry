use std::{collections::HashMap, fmt};

/// Which secret a line holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Label {
    /// Master secret, up to TLS 1.2.
    Master,
    ClientEarly,
    ClientHandshake,
    ServerHandshake,
    ClientTraffic,
    ServerTraffic,
}

impl Label {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "CLIENT_RANDOM" => Self::Master,
            "CLIENT_EARLY_TRAFFIC_SECRET" => Self::ClientEarly,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Self::ClientHandshake,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Self::ServerHandshake,
            "CLIENT_TRAFFIC_SECRET_0" => Self::ClientTraffic,
            "SERVER_TRAFFIC_SECRET_0" => Self::ServerTraffic,
            _ => return None,
        })
    }
}

type Random = [u8; 32];

/// Secrets of TLS connections, in the format of `SSLKEYLOGFILE` (RFC 9850), which browsers and
/// most TLS libraries can write.
#[derive(Clone, Default)]
pub struct KeyLog {
    secrets: HashMap<(Random, Label), Box<[u8]>>,
}

impl fmt::Debug for KeyLog {
    /// Secrets must not end up in a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLog").field("secrets", &self.secrets.len()).finish()
    }
}

impl KeyLog {
    /// Reads a key log. Lines that are comments, damaged or of an unknown kind are skipped: a
    /// program may still be writing the last one.
    pub fn parse(text: &[u8]) -> Self {
        let mut secrets = HashMap::new();
        for line in text.split(|&byte| byte == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else { continue };
            let mut words = line.split_ascii_whitespace();
            let (Some(label), Some(random), Some(secret), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                continue;
            };
            let random = hexadecimal(random).and_then(|random| Random::try_from(random).ok());
            // Every secret in use is as long as a hash: 32 or 48 bytes.
            let secret = hexadecimal(secret).filter(|secret| matches!(secret.len(), 32 | 48));
            if let (Some(label), Some(random), Some(secret)) = (Label::parse(label), random, secret)
            {
                secrets.insert((random, label), secret.into());
            }
        }
        Self { secrets }
    }
    /// True if no secret was found.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }
    pub(crate) fn get(&self, random: &Random, label: Label) -> Option<&[u8]> {
        self.secrets.get(&(*random, label)).map(AsRef::as_ref)
    }
}

fn hexadecimal(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok());
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_lines_are_skipped() {
        let random = "ab".repeat(32);
        let log = format!(
            "# comment\r\nCLIENT_RANDOM {random} {}\r\nEXPORTER_SECRET {random} {}\n\
             CLIENT_TRAFFIC_SECRET_0 {random} abc\nSERVER_TRAFFIC_SECRET_0 {random}\n\
             CLIENT_TRAFFIC_SECRET_0 {random} {}",
            "01".repeat(48),
            "02".repeat(32),
            "03".repeat(31),
        );
        let keys = KeyLog::parse(log.as_bytes());
        assert_eq!(keys.secrets.len(), 1);
        assert_eq!(keys.get(&[0xab; 32], Label::Master), Some([1; 48].as_slice()));
        assert_eq!(format!("{keys:?}"), "KeyLog { secrets: 1 }");
        assert!(KeyLog::parse(b"\xff\xfe\n\n").is_empty());
    }
}
