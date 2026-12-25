use crate::{
    FilterError, FilterErrorKind as Kind, MAX_DEPTH,
    eval::{Expr, Select, Test},
    fields::{self, Resolved},
    lexer::{self, Spanned, Token},
    value::{self, KeyRange, NameTable},
};
use octetry_core::{DissectorRegistry, FieldKind, FieldSpec};
use std::{ops::Range, ptr};

type Result<T> = std::result::Result<T, FilterError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equal,
    NotEqual,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
    Contains,
    In,
    NotIn,
}

impl Operator {
    const ALL: [(Self, &'static str, &'static str); 8] = [
        (Self::Equal, "==", "eq"),
        (Self::NotEqual, "!=", "ne"),
        (Self::Greater, ">", "gt"),
        (Self::GreaterOrEqual, ">=", "ge"),
        (Self::Less, "<", "lt"),
        (Self::LessOrEqual, "<=", "le"),
        (Self::Contains, "contains", "contains"),
        (Self::In, "in", "in"),
    ];

    fn from_token(token: &Token<'_>) -> Option<Self> {
        let found = Self::ALL.into_iter().find(|(_, symbol, word)| match token {
            Token::Symbol(s) => s == symbol,
            Token::Word(w) => w.eq_ignore_ascii_case(word),
            _ => false,
        });
        found.map(|(operator, ..)| operator)
    }
    fn name(self) -> &'static str {
        let found = Self::ALL.into_iter().find(|(operator, ..)| *operator == self);
        found.map_or("not in", |(_, name, _)| name)
    }
}

/// Value on the right of an operator: a literal, or a range between two of them.
struct Operand<'s> {
    start: Spanned<'s>,
    end: Option<Spanned<'s>>,
}

impl Operand<'_> {
    fn span(&self) -> Range<usize> {
        let end = self.end.as_ref().map_or(self.start.1.end, |(_, span)| span.end);
        self.start.1.start..end
    }
}

/// Field on the left of an operator.
struct Subject<'s> {
    name: &'s str,
    operator: Operator,
    operator_span: Range<usize>,
}

pub(crate) fn compile(source: &str, registry: &DissectorRegistry) -> Result<Expr> {
    let tokens = lexer::tokens(source)?;
    let mut parser = Parser { tokens, at: 0, depth: 0, registry, names: Vec::new() };
    if *parser.peek() == Token::End {
        return Ok(Expr::And(Vec::new()));
    }
    let expr = parser.any()?;
    match parser.peek() {
        Token::End => Ok(expr),
        _ => Err(parser.unexpected("`and`, `or` or the end of the filter")),
    }
}

/// Recursive descent: `or` binds less than `and`, which binds less than `not`.
struct Parser<'s, 'r> {
    /// Ends with `End`, which is never consumed.
    tokens: Vec<Spanned<'s>>,
    at: usize,
    depth: usize,
    registry: &'r DissectorRegistry,
    /// Enumerations already listed: doing so is slow.
    names: Vec<NameTable>,
}

impl<'s> Parser<'s, '_> {
    fn peek_at(&self, ahead: usize) -> &Token<'s> {
        self.tokens.get(self.at + ahead).map_or(&Token::End, |(token, _)| token)
    }
    fn peek(&self) -> &Token<'s> {
        self.peek_at(0)
    }
    fn span(&self) -> Range<usize> {
        self.tokens.get(self.at).map_or(0..0, |(_, span)| span.clone())
    }
    fn next(&mut self) -> Spanned<'s> {
        let found = (self.peek().clone(), self.span());
        if found.0 != Token::End {
            self.at += 1;
        }
        found
    }
    /// Consumes a symbol, or the word that means the same.
    fn accept(&mut self, symbol: &str, word: &str) -> bool {
        let found = is(self.peek(), symbol, word);
        if found {
            self.at += 1;
        }
        found
    }
    fn unexpected(&self, expected: &'static str) -> FilterError {
        let found = match self.peek() {
            Token::Word(word) => format!("`{word}`"),
            Token::Symbol(symbol) => format!("`{symbol}`"),
            Token::Text(_) => "a quoted text".into(),
            Token::End => "the end of the filter".into(),
        };
        FilterError::new(Kind::Unexpected { expected, found }, self.span())
    }

    fn any(&mut self) -> Result<Expr> {
        let first = self.all()?;
        let mut list = vec![first];
        while self.accept("||", "or") {
            list.push(self.all()?);
        }
        Ok(one_or(list, Expr::Or))
    }

    fn all(&mut self) -> Result<Expr> {
        let first = self.negation()?;
        let mut list = vec![first];
        while self.accept("&&", "and") {
            list.push(self.negation()?);
        }
        Ok(one_or(list, Expr::And))
    }

    fn negation(&mut self) -> Result<Expr> {
        // A loop, so that `!!!!tcp` needs no depth.
        let mut negated = false;
        while self.accept("!", "not") {
            negated = !negated;
        }
        let expr = self.primary()?;
        Ok(if negated { Expr::Not(Box::new(expr)) } else { expr })
    }

    fn primary(&mut self) -> Result<Expr> {
        const EXPECTED: &str = "a protocol, a field, an address or `(`";
        let span = self.span();
        if self.accept("(", "") {
            if self.depth >= MAX_DEPTH {
                return Err(FilterError::new(Kind::TooDeep { max: MAX_DEPTH }, span));
            }
            self.depth += 1;
            let expr = self.any()?;
            self.depth -= 1;
            if !self.accept(")", "") {
                return Err(self.unexpected("`and`, `or` or `)`"));
            }
            return Ok(expr);
        }
        match self.peek().clone() {
            Token::Text(text) => {
                self.at += 1;
                if text.is_empty() {
                    return Err(empty_text(span));
                }
                self.shortcut(FieldKind::Text, Test::ContainsText(text), span)
            }
            Token::Word(word) if !is_keyword(word) => {
                self.at += 1;
                self.word(word, span)
            }
            _ => Err(self.unexpected(EXPECTED)),
        }
    }

    fn word(&mut self, word: &'s str, span: Range<usize>) -> Result<Expr> {
        if word.eq_ignore_ascii_case("port")
            && let Token::Word(number) = self.peek()
            && value::integer(number).is_some()
        {
            let operand = self.operand(true)?;
            let whole = span.start..operand.span().end;
            let subject = Subject { name: "port", operator: Operator::In, operator_span: span };
            let names = NameTable { spec: &PORT, names: Vec::new() };
            let ranges = ranges(&subject, &names, &[operand])?;
            return self.shortcut(FieldKind::Port, Test::Ranges(ranges), whole);
        }
        for kind in [FieldKind::Ipv4, FieldKind::Ipv6, FieldKind::Mac] {
            if let Some(range) = value::parse_scalar(kind, word) {
                return self.shortcut(kind, Test::Ranges(vec![range]), span);
            }
        }
        if value::integer(word).is_some() {
            const ADVICE: &str = "a number alone is ambiguous: write `port 443`, or a field such as `frame.number == 443`";
            return Err(FilterError::new(Kind::Unsupported(ADVICE), span));
        }
        let Some(resolved) = fields::resolve(word, self.registry) else {
            let suggestion = fields::suggest(word, self.registry);
            return Err(FilterError::new(
                Kind::UnknownField { name: word.into(), suggestion },
                span,
            ));
        };
        match self.operator() {
            Some((operator, operator_span)) => {
                let subject = Subject { name: word, operator, operator_span };
                self.comparison(&subject, &resolved)
            }
            None => Ok(presence(&resolved)),
        }
    }

    /// A literal on its own: searches every field of its type.
    fn shortcut(&self, kind: FieldKind, test: Test, span: Range<usize>) -> Result<Expr> {
        if Operator::from_token(self.peek()).is_some() {
            const ADVICE: &str =
                "the field goes on the left of a comparison, the value on the right";
            return Err(FilterError::new(Kind::Unsupported(ADVICE), span));
        }
        if !self.registry.fields().any(|spec| spec.kind == kind) {
            let kind = value::describe(kind);
            return Err(FilterError::new(Kind::NothingToSearch { kind }, span));
        }
        Ok(Expr::Compare { tests: vec![(Select::Kind(kind), test)], negated: false })
    }

    fn operator(&mut self) -> Option<(Operator, Range<usize>)> {
        let start = self.span();
        if is(self.peek(), "", "not") && is(self.peek_at(1), "", "in") {
            self.at += 1;
            let end = self.span().end;
            self.at += 1;
            return Some((Operator::NotIn, start.start..end));
        }
        let operator = Operator::from_token(self.peek())?;
        self.at += 1;
        Some((operator, start))
    }

    /// Reads a literal, followed by the end of a range if `ranges` allows one.
    fn operand(&mut self, ranges: bool) -> Result<Operand<'s>> {
        let start = self.literal()?;
        let end = if ranges && self.accept("..", "") { Some(self.literal()?) } else { None };
        Ok(Operand { start, end })
    }

    fn literal(&mut self) -> Result<Spanned<'s>> {
        match self.peek() {
            Token::Word(_) | Token::Text(_) => Ok(self.next()),
            _ => Err(self.unexpected("a value")),
        }
    }

    fn operands(&mut self, operator: Operator) -> Result<Vec<Operand<'s>>> {
        if !matches!(operator, Operator::In | Operator::NotIn) {
            return Ok(vec![self.operand(false)?]);
        }
        if !self.accept("{", "") {
            return Err(self.unexpected("`{` and a list of values, such as {80, 443, 8000..8100}"));
        }
        let mut list = vec![self.operand(true)?];
        while self.accept(",", "") {
            list.push(self.operand(true)?);
        }
        if !self.accept("}", "") {
            return Err(self.unexpected("`,`, `..` or `}`"));
        }
        Ok(list)
    }

    fn comparison(&mut self, subject: &Subject<'s>, resolved: &Resolved) -> Result<Expr> {
        let operands = self.operands(subject.operator)?;
        let mut tests: Vec<(Select, Test)> = Vec::new();
        match resolved {
            Resolved::Packet(field, spec) => {
                tests.push((Select::Packet(*field), self.test(subject, spec, &operands)?));
            }
            Resolved::Fields(specs) => {
                // The value has to suit one of the fields behind an alias, not all of them.
                let mut error = None;
                for &spec in specs {
                    let test = match self.test(subject, spec, &operands) {
                        Ok(test) => test,
                        Err(e) => {
                            error.get_or_insert(e);
                            continue;
                        }
                    };
                    match tests.iter_mut().find(|(_, known)| *known == test) {
                        Some((Select::Fields(list), _)) => list.push(spec),
                        _ => tests.push((Select::Fields(vec![spec]), test)),
                    }
                }
                if let Some(error) = error.filter(|_| tests.is_empty()) {
                    return Err(error);
                }
            }
        }
        let negated = matches!(subject.operator, Operator::NotEqual | Operator::NotIn);
        Ok(Expr::Compare { tests, negated })
    }

    /// Checks types and builds the test of one field.
    fn test(
        &mut self,
        subject: &Subject<'_>,
        spec: &'static FieldSpec,
        operands: &[Operand<'_>],
    ) -> Result<Test> {
        use Operator as O;
        let unsupported = || {
            let kind = Kind::UnsupportedOperator {
                operator: subject.operator.name(),
                field: subject.name.into(),
                kind: value::describe(spec.kind),
            };
            Err(FilterError::new(kind, subject.operator_span.clone()))
        };
        match (spec.kind, subject.operator) {
            (FieldKind::Bool, O::Greater | O::GreaterOrEqual | O::Less | O::LessOrEqual) => {
                unsupported()
            }
            (
                FieldKind::Bool
                | FieldKind::Unsigned(_)
                | FieldKind::Signed
                | FieldKind::Port
                | FieldKind::Mac
                | FieldKind::Ipv4
                | FieldKind::Ipv6
                | FieldKind::Timestamp,
                operator,
            ) => {
                if operator == O::Contains {
                    return unsupported();
                }
                let known = self.names.iter().position(|n| ptr::eq(n.spec, spec));
                let index = known.unwrap_or_else(|| {
                    self.names.push(NameTable::new(spec));
                    self.names.len() - 1
                });
                let none = NameTable { spec, names: Vec::new() };
                ranges(subject, self.names.get(index).unwrap_or(&none), operands).map(Test::Ranges)
            }
            (
                FieldKind::Text | FieldKind::Bytes,
                O::Greater | O::GreaterOrEqual | O::Less | O::LessOrEqual,
            ) => unsupported(),
            (FieldKind::Text | FieldKind::Bytes, operator) => {
                let mut list = Vec::new();
                for operand in operands {
                    if operand.end.is_some() {
                        const ADVICE: &str = "ranges apply to numbers, addresses and times only";
                        return Err(FilterError::new(Kind::Unsupported(ADVICE), operand.span()));
                    }
                    list.push(self.content(subject, spec, &operand.start)?);
                }
                Ok(match (operator, list.as_mut_slice()) {
                    (O::Contains, [part]) => Test::Contains(std::mem::take(part)),
                    _ => Test::OneOf(list),
                })
            }
            _ => {
                let kind = Kind::NotComparable { field: subject.name.into() };
                Err(FilterError::new(kind, subject.operator_span.clone()))
            }
        }
    }

    /// Literal compared with a text or with bytes.
    fn content(
        &self,
        subject: &Subject<'_>,
        spec: &'static FieldSpec,
        (literal, span): &Spanned<'_>,
    ) -> Result<Vec<u8>> {
        let found = match literal {
            // Bare words are accepted as text unless they mean something else.
            Token::Word(word) if spec.kind == FieldKind::Text => {
                let taken = is_keyword(word) || fields::resolve(word, self.registry).is_some();
                (!taken).then(|| word.as_bytes().to_vec())
            }
            literal => value::bytes(literal),
        };
        match found {
            Some(part) if part.is_empty() && subject.operator == Operator::Contains => {
                Err(empty_text(span.clone()))
            }
            Some(part) => Ok(part),
            None => Err(invalid(subject, spec.kind, None, span.clone(), false)),
        }
    }
}

/// Type of the `port` shortcut.
static PORT: FieldSpec = FieldSpec::new("port", "Port", FieldKind::Port);

fn is(token: &Token<'_>, symbol: &str, word: &str) -> bool {
    match token {
        Token::Symbol(found) => *found == symbol,
        Token::Word(found) => found.eq_ignore_ascii_case(word),
        _ => false,
    }
}

fn is_keyword(word: &str) -> bool {
    ["and", "or", "not"].iter().any(|k| word.eq_ignore_ascii_case(k))
        || Operator::from_token(&Token::Word(word)).is_some()
}

fn one_or(mut list: Vec<Expr>, combine: fn(Vec<Expr>) -> Expr) -> Expr {
    match list.pop() {
        Some(only) if list.is_empty() => only,
        Some(last) => {
            list.push(last);
            combine(list)
        }
        None => combine(list),
    }
}

fn presence(resolved: &Resolved) -> Expr {
    match resolved {
        // `malformed` and `truncated` state a fact; the frame fields always exist.
        Resolved::Packet(field, spec) if spec.kind == FieldKind::Bool => {
            let test = Test::Ranges(vec![(1, 1)]);
            Expr::Compare { tests: vec![(Select::Packet(*field), test)], negated: false }
        }
        Resolved::Packet(..) => Expr::And(Vec::new()),
        Resolved::Fields(specs) => {
            let (roots, fields): (Vec<_>, Vec<_>) =
                specs.iter().partition(|spec| spec.kind == FieldKind::Protocol);
            let mut list: Vec<Expr> = roots.into_iter().map(Expr::Protocol).collect();
            if !fields.is_empty() {
                list.push(Expr::Present(fields));
            }
            one_or(list, Expr::Or)
        }
    }
}

fn empty_text(span: Range<usize>) -> FilterError {
    FilterError::new(Kind::Unsupported("an empty text is contained in everything"), span)
}

fn invalid(
    subject: &Subject<'_>,
    kind: FieldKind,
    suggestion: Option<&'static str>,
    span: Range<usize>,
    named: bool,
) -> FilterError {
    let expected = value::expected(kind, named);
    FilterError::new(Kind::InvalidValue { field: subject.name.into(), expected, suggestion }, span)
}

/// Keys accepted by a comparison with a scalar field: sorted, disjoint ranges.
fn ranges(
    subject: &Subject<'_>,
    names: &NameTable,
    operands: &[Operand<'_>],
) -> Result<Vec<KeyRange>> {
    let kind = names.spec.kind;
    let several = |(token, span): &Spanned<'_>| {
        value::scalar(kind, names, token).ok_or_else(|| {
            let suggestion = match token {
                Token::Word(word) => fields::closest(word, names.names.iter().map(|n| n.0)),
                _ => None,
            };
            invalid(subject, kind, suggestion, span.clone(), !names.names.is_empty())
        })
    };
    let single = |literal: &Spanned<'_>| match several(literal)?.as_slice() {
        [(start, end)] if start == end => Ok(*start),
        _ => Err(FilterError::new(Kind::NotSingle, literal.1.clone())),
    };
    let mut list = Vec::new();
    for operand in operands {
        let start = &operand.start;
        match (subject.operator, &operand.end) {
            // Nothing is above the largest key, nor below the smallest.
            (Operator::Greater, _) => {
                list.extend(single(start)?.checked_add(1).map(|key| (key, u128::MAX)));
            }
            (Operator::GreaterOrEqual, _) => list.push((single(start)?, u128::MAX)),
            (Operator::Less, _) => list.extend(single(start)?.checked_sub(1).map(|key| (0, key))),
            (Operator::LessOrEqual, _) => list.push((0, single(start)?)),
            (_, None) => list.extend(several(start)?),
            (_, Some(end)) => {
                let range = (single(start)?, single(end)?);
                if range.0 > range.1 {
                    return Err(FilterError::new(Kind::ReversedRange, operand.span()));
                }
                list.push(range);
            }
        }
    }
    list.sort_unstable();
    let mut merged: Vec<KeyRange> = Vec::with_capacity(list.len());
    for (start, end) in list {
        match merged.last_mut() {
            Some((_, last)) if start <= last.saturating_add(1) => *last = end.max(*last),
            _ => merged.push((start, end)),
        }
    }
    Ok(merged)
}
