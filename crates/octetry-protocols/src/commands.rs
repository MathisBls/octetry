//! Protocols made of command and reply lines: FTP (RFC 959), SMTP (RFC 5321), POP3
//! (RFC 1939) and IMAP (RFC 9051).

use crate::{
    http::{line, part},
    support::{unsigned, write_text},
};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

/// Lines read in one segment.
const MAX_LINES: usize = 128;

/// How replies are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    /// `250 text`, or `250-text` when other lines follow.
    Code,
    /// `+OK text` or `-ERR text`.
    Sign,
    /// `tag OK text` or `* text`.
    Tag,
}

/// Dissector of one of these protocols.
pub struct Commands {
    spec: &'static ProtocolSpec,
    style: Style,
    verbs: &'static [&'static str],
    line: &'static FieldSpec,
    tag: Option<&'static FieldSpec>,
    command: &'static FieldSpec,
    argument: &'static FieldSpec,
    /// A number for `Style::Code`, otherwise text.
    status: &'static FieldSpec,
    text: &'static FieldSpec,
}

macro_rules! protocol {
    ($module:ident, $prefix:literal, $name:literal, $short:literal, $style:ident, $status:expr,
     [$($verb:literal)*] $(, $tag:ident)?) => {
        #[doc = $name]
        pub mod $module {
            use super::*;

            /// Whole line.
            pub static LINE: FieldSpec =
                FieldSpec::new(concat!($prefix, ".line"), "Line", FieldKind::Text);
            $(/// Mark that links a reply to its command.
            pub static $tag: FieldSpec =
                FieldSpec::new(concat!($prefix, ".tag"), "Tag", FieldKind::Text);)?
            /// Command.
            pub static COMMAND: FieldSpec =
                FieldSpec::new(concat!($prefix, ".request.command"), "Command", FieldKind::Text);
            /// What follows the command.
            pub static ARGUMENT: FieldSpec =
                FieldSpec::new(concat!($prefix, ".request.arg"), "Argument", FieldKind::Text);
            /// Result.
            pub static STATUS: FieldSpec =
                FieldSpec::new(concat!($prefix, ".response.status"), "Status", $status);
            /// Text of the reply.
            pub static TEXT: FieldSpec =
                FieldSpec::new(concat!($prefix, ".response.text"), "Text", FieldKind::Text);

            /// Protocol description.
            pub static SPEC: ProtocolSpec = ProtocolSpec {
                root: FieldSpec::new($prefix, $name, FieldKind::Protocol),
                short_name: $short,
                fields: &[&LINE, $(&$tag,)? &COMMAND, &ARGUMENT, &STATUS, &TEXT],
            };

            /// Dissector.
            pub static DISSECTOR: Commands = Commands {
                spec: &SPEC,
                style: Style::$style,
                verbs: &[$($verb),*],
                line: &LINE,
                tag: tag!($($tag)?),
                command: &COMMAND,
                argument: &ARGUMENT,
                status: &STATUS,
                text: &TEXT,
            };
        }
    };
}

macro_rules! tag {
    () => {
        None
    };
    ($tag:ident) => {
        Some(&$tag)
    };
}

const NUMBER: FieldKind = FieldKind::Unsigned(Base::Dec);

protocol!(ftp, "ftp", "File Transfer Protocol", "FTP", Code, NUMBER, [
    "USER" "PASS" "ACCT" "CWD" "CDUP" "SMNT" "QUIT" "REIN" "PORT" "PASV" "TYPE" "STRU" "MODE"
    "RETR" "STOR" "STOU" "APPE" "ALLO" "REST" "RNFR" "RNTO" "ABOR" "DELE" "RMD" "MKD" "PWD" "LIST"
    "NLST" "SITE" "SYST" "STAT" "HELP" "NOOP" "AUTH" "PBSZ" "PROT" "CCC" "FEAT" "OPTS" "LANG"
    "EPRT" "EPSV" "MDTM" "SIZE" "MLST" "MLSD" "XCWD" "XCUP" "XMKD" "XRMD" "XPWD"
]);
protocol!(smtp, "smtp", "Simple Mail Transfer Protocol", "SMTP", Code, NUMBER, [
    "HELO" "EHLO" "MAIL" "RCPT" "DATA" "BDAT" "RSET" "VRFY" "EXPN" "HELP" "NOOP" "QUIT" "AUTH"
    "STARTTLS"
]);
protocol!(pop, "pop", "Post Office Protocol", "POP3", Sign, FieldKind::Text, [
    "USER" "PASS" "APOP" "AUTH" "STAT" "LIST" "RETR" "DELE" "NOOP" "RSET" "QUIT" "TOP" "UIDL"
    "CAPA" "STLS"
]);
protocol!(imap, "imap", "Internet Message Access Protocol", "IMAP", Tag, FieldKind::Text, [
    "CAPABILITY" "NOOP" "LOGOUT" "STARTTLS" "AUTHENTICATE" "LOGIN" "SELECT" "EXAMINE" "CREATE"
    "DELETE" "RENAME" "SUBSCRIBE" "UNSUBSCRIBE" "LIST" "LSUB" "STATUS" "APPEND" "CHECK" "CLOSE"
    "UNSELECT" "EXPUNGE" "SEARCH" "FETCH" "STORE" "COPY" "MOVE" "UID" "IDLE" "ENABLE" "NAMESPACE"
    "ID"
], TAG);

/// Part of a line and where it starts.
#[derive(Clone, Copy)]
struct Piece<'a>(usize, &'a [u8]);

/// Meaning of a line.
struct Parsed<'a> {
    tag: Option<Piece<'a>>,
    /// Command and status exclude each other. Both are missing from some IMAP replies.
    command: Option<Piece<'a>>,
    status: Option<Piece<'a>>,
    rest: Piece<'a>,
}

/// First word, and what follows the space after it.
fn word<'a>(Piece(at, bytes): Piece<'a>) -> (Piece<'a>, Piece<'a>) {
    let end = bytes.iter().position(|b| *b == b' ').unwrap_or(bytes.len());
    let rest = bytes.get(end + 1..).unwrap_or_default();
    let rest_at = if rest.is_empty() { at + end } else { at + end + 1 };
    (Piece(at, bytes.get(..end).unwrap_or(bytes)), Piece(rest_at, rest))
}

impl Commands {
    fn is_verb(&self, word: &[u8]) -> bool {
        self.verbs.iter().any(|verb| word.eq_ignore_ascii_case(verb.as_bytes()))
    }

    fn parse<'a>(&self, line: &'a [u8]) -> Option<Parsed<'a>> {
        let whole = Piece(0, line);
        let (first, rest) = word(whole);
        let command = |tag, command: Piece<'a>, rest| {
            let command = Some(command).filter(|c| self.is_verb(c.1))?;
            Some(Parsed { tag, command: Some(command), status: None, rest })
        };
        let reply = |tag, status, rest| Some(Parsed { tag, command: None, status, rest });
        match self.style {
            Style::Code => match line {
                [b'1'..=b'6', b'0'..=b'9', b'0'..=b'9', end @ ..]
                    if end.is_empty() || matches!(end.first(), Some(b' ' | b'-')) =>
                {
                    let (code, _) = line.split_at_checked(3)?;
                    let text = end.get(1..).unwrap_or_default();
                    let at = if text.is_empty() { 3 } else { 4 };
                    reply(None, Some(Piece(0, code)), Piece(at, text))
                }
                _ => command(None, first, rest),
            },
            Style::Sign if matches!(first.1, b"+OK" | b"-ERR" | b"+") => {
                reply(None, Some(first), rest)
            }
            Style::Sign => command(None, first, rest),
            Style::Tag => {
                let (second, after) = word(rest);
                let is = |words: &[&[u8]]| words.iter().any(|w| second.1.eq_ignore_ascii_case(w));
                match first.1 {
                    b"+" => reply(None, Some(first), rest),
                    b"*" if is(&[b"OK", b"NO", b"BAD", b"BYE", b"PREAUTH"]) => {
                        reply(Some(first), Some(second), after)
                    }
                    b"*" if !rest.1.is_empty() => reply(Some(first), None, rest),
                    tag if !tag.is_empty() && tag.iter().all(u8::is_ascii_alphanumeric) => {
                        if is(&[b"OK", b"NO", b"BAD"]) {
                            reply(Some(first), Some(second), after)
                        } else {
                            command(Some(first), second, after)
                        }
                    }
                    _ => None,
                }
            }
        }
    }

    fn emit(&self, cx: &mut DissectionContext<'_>, parsed: &Parsed<'_>, range: ByteRange) {
        cx.group(self.line, StoredValue::Text(range), range, |cx| {
            if let (Some(field), Some(Piece(at, tag))) = (self.tag, parsed.tag) {
                part(cx, field, range, at, tag);
            }
            let Piece(rest_at, rest) = parsed.rest;
            if let Some(Piece(at, command)) = parsed.command {
                part(cx, self.command, range, at, command);
                if !rest.is_empty() {
                    part(cx, self.argument, range, rest_at, rest);
                }
                return;
            }
            match parsed.status {
                Some(Piece(_, code)) if self.style == Style::Code => {
                    let digits = code.iter().map(|b| u64::from(b.wrapping_sub(b'0')));
                    let value = digits.fold(0, |total, digit| total * 10 + digit);
                    let at = ByteRange::at(range.start(), 3);
                    cx.add(self.status, StoredValue::Unsigned(value), at);
                }
                Some(Piece(at, status)) => {
                    part(cx, self.status, range, at, status);
                }
                None => {}
            }
            if !rest.is_empty() {
                part(cx, self.text, range, rest_at, rest);
            }
        });
    }
}

impl Dissector for Commands {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(self.spec)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        // A segment may start anywhere, for example in the middle of a mail.
        let bytes = input.captured();
        let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
        self.parse(line.strip_suffix(b"\r").unwrap_or(line)).is_some()
    }

    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let mut input = input.in_stream();
        // Code of a reply that continues: its next lines may be free text.
        let mut open: Option<&[u8]> = None;
        for _ in 0..MAX_LINES {
            if input.wire_len() == 0 {
                return Ok(Next::Done);
            }
            if open.is_none() && !self.accepts(input) {
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
            let (text, range) = line(cx, &mut input, self.line)?;
            let code = text.get(..3).filter(|_| self.style == Style::Code);
            let parsed = self.parse(text).filter(|_| open.is_none() || open == code);
            match parsed {
                Some(parsed) => self.emit(cx, &parsed, range),
                None => cx.add(self.line, StoredValue::Text(range), range),
            }
            match text.get(3) {
                Some(b'-') if open.is_none() && self.reply_code(text) => open = code,
                Some(b'-') => {}
                _ if open == code => open = None,
                _ => {}
            }
            // The size of raw content that follows, in IMAP.
            if self.style == Style::Tag && text.ends_with(b"}") && input.wire_len() > 0 {
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
        }
        Err(cx.fail(DiagnosticKind::ResourceLimit, input.range()))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        // The first line is what matters: the others often list details.
        let Some(line) = layer.root().and_then(|root| root.children().next()) else {
            return Ok(());
        };
        match line.value() {
            FieldValue::Str(text) => write_text(out, text),
            _ => match unsigned(layer.get(self.status)) {
                Some(code) => write!(out, "{code}"),
                None => Ok(()),
            },
        }
    }
}

impl Commands {
    fn reply_code(&self, line: &[u8]) -> bool {
        self.style == Style::Code && self.parse(line).is_some_and(|p| p.status.is_some())
    }
}
