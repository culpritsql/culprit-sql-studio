//! Plan expressions can contain numeric name components and already masked identifiers.
//! Resolve ambiguous spans in each grammar mode before reading the names.

use crate::{
    GrammarProfile,
    dialect::SqlMode,
    sql::{
        qualifiers::{MaskedPart, Tok, TokKind, parts_that_name_nothing},
        scanner::{RawSpan, ScanOptions, Scanner},
    },
};

pub(super) fn invalid_name_parts(expr: &str, grammar: &GrammarProfile) -> Option<Vec<MaskedPart>> {
    let modes = grammar.modes;
    if modes.is_empty() {
        return invalid_name_parts_in_mode(
            expr,
            grammar,
            SqlMode {
                backslash: crate::dialect::Backslash::Literal,
                double_quote: crate::dialect::DoubleQuote::Identifier,
            },
        );
    }
    let first = invalid_name_parts_in_mode(expr, grammar, modes[0])?;
    for &mode in &modes[1..] {
        if invalid_name_parts_in_mode(expr, grammar, mode)? != first {
            return None;
        }
    }
    Some(first)
}

fn invalid_name_parts_in_mode(expr: &str, grammar: &GrammarProfile, mode: SqlMode) -> Option<Vec<MaskedPart>> {
    let raw = expression_tokens(expr, grammar, mode)?;
    let mut tokens = Vec::with_capacity(raw.len());
    for (index, token) in raw.iter().enumerate() {
        token.resolve(expr, raw.get(index + 1), &mut tokens);
    }
    parts_that_name_nothing(&tokens)
}

#[derive(Clone, Copy)]
enum ExpressionPart<'a> {
    Resolved(TokKind<'a>),
    Marker(TokKind<'a>),
    DottedNumber { dot: usize },
}

#[derive(Clone, Copy)]
struct ExpressionToken<'a> {
    start: usize,
    end: usize,
    part: ExpressionPart<'a>,
}

fn expression_tokens<'a>(expr: &'a str, grammar: &GrammarProfile, mode: SqlMode) -> Option<Vec<ExpressionToken<'a>>> {
    use ExpressionPart::{DottedNumber, Marker, Resolved};
    let mut tokens = Vec::new();
    let mut scanner = Scanner::new(expr, ScanOptions::for_redact_mode(grammar, mode));
    while let Some((start, end, span)) = scanner.next_span() {
        let part = match span {
            RawSpan::Whitespace(_) | RawSpan::BlockComment { closed: true, .. } | RawSpan::LineComment { .. } => {
                continue;
            }
            RawSpan::StringLiteral { closed: false, .. }
            | RawSpan::QuotedIdentifier { closed: false, .. }
            | RawSpan::DollarString { closed: false, .. }
            | RawSpan::BlockComment { closed: false, .. } => return None,
            RawSpan::Word(word) => Resolved(TokKind::Word(word)),
            RawSpan::QuotedIdentifier { .. } if !grammar.is_valid_quoted_identifier_token(&expr[start..end]) => {
                Resolved(TokKind::InvalidQuotedIdent)
            }
            RawSpan::QuotedIdentifier { .. } | RawSpan::StringLiteral { quote: '"', .. } => {
                Resolved(TokKind::ChainPart)
            }
            RawSpan::Number(raw) => match raw.find('.') {
                None => Resolved(TokKind::NumberPart),
                Some(offset) => DottedNumber { dot: start + offset },
            },
            RawSpan::Punct("?") | RawSpan::Marker("?") => Marker(TokKind::ChainPart),
            RawSpan::Punct("…") => Marker(TokKind::EllipsisPart),
            RawSpan::Punct(p) if !p.is_empty() && p.bytes().all(|byte| byte == b'.') => {
                tokens.extend((start..end).map(|start| ExpressionToken {
                    start,
                    end: start + 1,
                    part: Resolved(TokKind::Dot),
                }));
                continue;
            }
            RawSpan::Punct(p) if p.contains('.') => Resolved(TokKind::Unclassifiable),
            RawSpan::Punct(p) => Resolved(TokKind::punctuation(p)),
            RawSpan::OpaqueText(_) => Resolved(TokKind::Unclassifiable),
            _ => Resolved(TokKind::Other),
        };
        tokens.push(ExpressionToken { start, end, part });
    }
    Some(tokens)
}

impl<'a> ExpressionToken<'a> {
    fn starts_with_dot(self) -> bool {
        match self.part {
            ExpressionPart::DottedNumber { dot } => dot == self.start,
            ExpressionPart::Resolved(kind) => kind == TokKind::Dot,
            ExpressionPart::Marker(_) => false,
        }
    }

    fn extends_name(self) -> bool {
        match self.part {
            ExpressionPart::Resolved(kind) => kind.is_name_part() || kind == TokKind::Star,
            ExpressionPart::Marker(_) | ExpressionPart::DottedNumber { .. } => true,
        }
    }

    fn resolve(self, text: &str, next: Option<&Self>, tokens: &mut Vec<Tok<'a>>) {
        let Self { start, end, part } = self;
        let touches_dot =
            tokens.last().is_some_and(|t| t.kind == TokKind::Dot) || next.is_some_and(|t| t.starts_with_dot());
        let kind = match part {
            ExpressionPart::Resolved(kind) => kind,
            ExpressionPart::Marker(kind) if touches_dot => kind,
            ExpressionPart::Marker(_) => TokKind::Other,
            ExpressionPart::DottedNumber { dot } => {
                let tail = &text[dot + 1..end];
                let named_tail = tail.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
                let qualified = if dot == start {
                    previous_name(text, tokens.last(), start) || !plain_decimal_tail(tail)
                } else if tail.is_empty() {
                    next.is_some_and(|t| t.extends_name() && connected(&text[end..t.start]))
                } else {
                    named_tail
                };
                if touches_dot || qualified {
                    if start < dot {
                        tokens.push(Tok { start, end: dot, kind: TokKind::NumberPart });
                    }
                    tokens.push(Tok { start: dot, end: dot + 1, kind: TokKind::Dot });
                    if !tail.is_empty() {
                        let kind = if dot > start && named_tail { TokKind::ChainPart } else { TokKind::NumberPart };
                        tokens.push(Tok { start: dot + 1, end, kind });
                    }
                    return;
                }
                TokKind::Other
            }
        };
        tokens.push(Tok { start, end, kind });
    }
}

fn connected(gap: &str) -> bool {
    gap.is_empty() || gap.contains("/*") || gap.contains("--")
}

fn previous_name(text: &str, previous: Option<&Tok<'_>>, start: usize) -> bool {
    let Some(token) = previous else { return false };
    if !token.kind.is_name_part() || !connected(&text[token.end..start]) {
        return false;
    }
    let TokKind::Word(word) = token.kind else { return true };
    if token.end == start {
        return true;
    }
    // A keyword separated by a comment can still precede a fractional literal.
    const BEFORE_VALUE: &[&str] = &[
        "WHERE",
        "GROUP",
        "HAVING",
        "ORDER",
        "LIMIT",
        "OFFSET",
        "FETCH",
        "WINDOW",
        "SET",
        "VALUES",
        "SELECT",
        "WITH",
        "UNION",
        "INTERSECT",
        "EXCEPT",
        "RETURNING",
        "FOR",
        "QUALIFY",
        "SETTINGS",
        "FORMAT",
        "FROM",
        "JOIN",
        "STRAIGHT_JOIN",
        "INTO",
        "UPDATE",
        "TABLE",
        "AS",
        "ON",
        "USING",
        "AND",
        "OR",
        "NOT",
        "IN",
        "IS",
        "CASE",
        "WHEN",
        "THEN",
        "ELSE",
        "BETWEEN",
        "LIKE",
        "ILIKE",
        "BY",
    ];
    !BEFORE_VALUE.iter().any(|kw| word.eq_ignore_ascii_case(kw))
}

/// A standalone .5 or .5e-2 is a literal. A suffix such as .2026orders names a component.
fn plain_decimal_tail(tail: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let Some((fraction, exponent)) = tail.split_once(['e', 'E']) else { return digits(tail) };
    digits(fraction) && digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent))
}
