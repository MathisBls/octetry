use std::{fmt::Write, ops::Range};

/// Why a filter was rejected, and where.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub struct FilterError {
    kind: FilterErrorKind,
    span: Range<usize>,
}

impl FilterError {
    pub(crate) fn new(kind: FilterErrorKind, span: Range<usize>) -> Self {
        Self { kind, span }
    }
    /// Nature of the problem.
    pub fn kind(&self) -> &FilterErrorKind {
        &self.kind
    }
    /// Bytes of the filter concerned, always on character boundaries. Empty at the end
    /// of the filter when something is missing there.
    pub fn span(&self) -> Range<usize> {
        self.span.clone()
    }
    /// Three lines for a terminal: the filter, carets under the span, and the message.
    /// `source` is the text that was compiled. Control characters are shown as spaces.
    pub fn render(&self, source: &str) -> String {
        let mut line = String::with_capacity(source.len());
        let mut carets = String::new();
        for (at, c) in source.char_indices() {
            line.push(if c.is_control() { ' ' } else { c });
            if at < self.span.start {
                carets.push(' ');
            } else if at < self.span.end {
                carets.push('^');
            }
        }
        if !carets.ends_with('^') {
            carets.push('^');
        }
        // Writing to a String cannot fail.
        let _ = write!(line, "\n{carets}\n{self}");
        line
    }
}

/// Nature of a [`FilterError`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FilterErrorKind {
    /// Longer than [`MAX_LENGTH`](crate::MAX_LENGTH).
    #[error("the filter is {len} bytes long, the maximum is {max}")]
    TooLong {
        /// Length found.
        len: usize,
        /// Length accepted.
        max: usize,
    },
    /// Deeper than [`MAX_DEPTH`](crate::MAX_DEPTH).
    #[error("parentheses are nested more than {max} levels deep")]
    TooDeep {
        /// Depth accepted.
        max: usize,
    },
    /// Character that starts no token.
    #[error("unexpected character {found:?}{hint}")]
    UnexpectedCharacter {
        /// Character found.
        found: char,
        /// What to write instead, or nothing.
        hint: &'static str,
    },
    /// Missing closing quote.
    #[error("this text has no closing quote")]
    UnterminatedText,
    /// Unknown backslash sequence.
    #[error(r#"unknown escape sequence, expected \" \\ \n \r \t or \x and two hexadecimal digits"#)]
    InvalidEscape,
    /// Something else was expected here.
    #[error("expected {expected}, found {found}")]
    Unexpected {
        /// What would be accepted.
        expected: &'static str,
        /// What is there.
        found: String,
    },
    /// Name that no registered protocol declares.
    #[error("unknown field `{name}`{}", unknown_hint(*.suggestion))]
    UnknownField {
        /// Name as written.
        name: String,
        /// Closest known name.
        suggestion: Option<&'static str>,
    },
    /// Protocol or group used in a comparison.
    #[error("`{field}` has no value to compare: write `{field}` alone to test its presence")]
    NotComparable {
        /// Name as written.
        field: String,
    },
    /// Operator that makes no sense for this type.
    #[error("`{operator}` does not apply to `{field}`, which is {kind}")]
    UnsupportedOperator {
        /// Operator as written in the documentation.
        operator: &'static str,
        /// Name as written.
        field: String,
        /// Type of the field.
        kind: &'static str,
    },
    /// Value of the wrong type or out of range.
    #[error("invalid value for `{field}`, expected {expected}{}", did_you_mean(*.suggestion))]
    InvalidValue {
        /// Name as written.
        field: String,
        /// What would be accepted.
        expected: &'static str,
        /// Closest known enumeration name.
        suggestion: Option<&'static str>,
    },
    /// A single value is needed, not a subnet or a name shared by several values.
    #[error("a single value is needed here")]
    NotSingle,
    /// Range whose start is above its end.
    #[error("this range starts after its end")]
    ReversedRange,
    /// No registered protocol has a field of the type searched by a shortcut.
    #[error("no known protocol has a field of this type: {kind}")]
    NothingToSearch {
        /// Type searched.
        kind: &'static str,
    },
    /// Understood, but not part of the language.
    #[error("{0}")]
    Unsupported(&'static str),
}

fn did_you_mean(suggestion: Option<&'static str>) -> String {
    suggestion.map_or_else(String::new, |name| format!(", did you mean `{name}`?"))
}

fn unknown_hint(suggestion: Option<&'static str>) -> String {
    if suggestion.is_none() {
        return "; to search for text, put it between double quotes".into();
    }
    did_you_mean(suggestion)
}
