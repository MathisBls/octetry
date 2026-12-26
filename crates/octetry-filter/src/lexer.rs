use crate::{FilterError, FilterErrorKind, MAX_LENGTH};
use std::ops::Range;

/// Lexical unit. Words keep their raw text: what they mean (field, keyword, number,
/// address, name) depends on their position and on the field they are compared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token<'s> {
    Word(&'s str),
    /// Quoted text, unescaped. Bytes, because `\x` can produce any of them.
    Text(Vec<u8>),
    /// Operator or punctuation, as written.
    Symbol(&'static str),
    End,
}

pub(crate) type Spanned<'s> = (Token<'s>, Range<usize>);

/// Longest first: `!=` must win over `!`.
const SYMBOLS: [&str; 15] =
    ["==", "!=", ">=", "<=", "&&", "||", "..", ">", "<", "!", "(", ")", "{", "}", ","];

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-' | b'/')
}

/// Splits `source` into tokens; the last one is always `End`.
pub(crate) fn tokens(source: &str) -> Result<Vec<Spanned<'_>>, FilterError> {
    let len = source.len();
    if len > MAX_LENGTH {
        return Err(FilterError::new(FilterErrorKind::TooLong { len, max: MAX_LENGTH }, 0..len));
    }
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(rest) = source.get(at..)
        && let Some(first) = rest.chars().next()
    {
        if first.is_whitespace() {
            at += first.len_utf8();
            continue;
        }
        let (token, size) = if first == '"' {
            text(rest, at)?
        } else if let Some(symbol) = SYMBOLS.into_iter().find(|s| rest.starts_with(s)) {
            (Token::Symbol(symbol), symbol.len())
        } else {
            let size = rest.bytes().take_while(|&b| is_word(b)).count();
            // `8000..8100` is a range, not a word.
            let word = rest.get(..size).unwrap_or_default();
            let word = word.split_once("..").map_or(word, |(start, _)| start);
            if word.is_empty() {
                let kind = FilterErrorKind::UnexpectedCharacter { found: first, hint: hint(first) };
                return Err(FilterError::new(kind, at..at + first.len_utf8()));
            }
            (Token::Word(word), word.len())
        };
        out.push((token, at..at + size));
        at += size;
    }
    out.push((Token::End, len..len));
    Ok(out)
}

fn hint(found: char) -> &'static str {
    match found {
        '=' => ", write `==` to compare",
        '&' => ", write `&&` or `and`",
        '|' => ", write `||` or `or`",
        '\'' | '“' | '”' | '«' | '»' => ", write text between double quotes \"",
        _ => "",
    }
}

/// Reads a quoted text at the start of `rest`; returns it with its size in the source.
fn text(rest: &str, at: usize) -> Result<(Token<'static>, usize), FilterError> {
    let mut out = Vec::new();
    let mut chars = rest.char_indices().skip(1);
    while let Some((start, c)) = chars.next() {
        match c {
            '"' => return Ok((Token::Text(out), start + 1)),
            '\\' => {
                let mut end = start + 1;
                let mut next = || {
                    let (i, c) = chars.next()?;
                    end = i + c.len_utf8();
                    Some(c)
                };
                let byte = match next() {
                    Some('"') => Some(b'"'),
                    Some('\\') => Some(b'\\'),
                    Some('n') => Some(b'\n'),
                    Some('r') => Some(b'\r'),
                    Some('t') => Some(b'\t'),
                    Some('x') => {
                        let mut digit = || next().and_then(|c| c.to_digit(16));
                        let value = digit().and_then(|high| Some(high * 16 + digit()?));
                        value.and_then(|v| u8::try_from(v).ok())
                    }
                    _ => None,
                };
                let Some(byte) = byte else {
                    let span = at + start..at + end;
                    return Err(FilterError::new(FilterErrorKind::InvalidEscape, span));
                };
                out.push(byte);
            }
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Err(FilterError::new(FilterErrorKind::UnterminatedText, at..at + rest.len()))
}
