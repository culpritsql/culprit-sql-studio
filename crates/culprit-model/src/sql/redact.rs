//! SQL statement, expression, and prose redaction built on the single canonical scanner in [`crate::sql::scanner`].
//!
//! Policy v2 (S1–S9, N1–N3, P1–P5): fail closed by construction. Every keep decision depends only on a token's
//! lexical class across all modeled modes in `grammar.modes`, the statement class, and data declared by the grammar
//! (plus N2's single-statement corroboration check, which can only keep an identifier already emitted elsewhere in
//! the same statement).

use std::collections::{HashSet, VecDeque};

use super::scanner::{
    ProseSpan, RawSpan, ScanOptions, Scanner, has_apparent_inner_block_opener, scan_prose, scan_spanned,
    skip_quoted_closed_bytes,
};
use crate::dialect::{Backslash, DoubleQuote, GrammarProfile, LineCommentKind, SqlMode};

/// Maximum byte length accepted by statement, expression, and prose redaction before failing closed.
pub const MAX_REDACT_INPUT_BYTES: usize = crate::plan::MAX_PLAN_BYTES;

/// Maximum parenthesis nesting depth tracked during SQL redaction before failing closed.
pub const MAX_REDACT_PAREN_DEPTH: usize = 256;

/// Maximum token count scanned during SQL, expression, or prose redaction before failing closed.
pub const MAX_REDACT_TOKENS: usize = 65_536;

/// Resource bound reached during redaction; callers that require a redacted string fail closed to `"…"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactLimit {
    InputTooLarge,
    NestingTooDeep,
    TooManyTokens,
}

/// Origin of prose handed to prose redaction; there is no default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProseSource {
    /// Text authored by the product itself (P1–P5).
    Product,
    /// Text supplied by an end user, such as a share title or timeline mark (P1–P4; all numbers masked).
    User,
    /// Text produced by a database engine or driver; withheld whole.
    Engine,
}

pub(crate) fn double_quote_for(grammar: &GrammarProfile, _ansi_quotes: bool) -> DoubleQuote {
    if grammar.modes.iter().any(|mode| mode.double_quote == DoubleQuote::String) {
        DoubleQuote::String
    } else {
        grammar.default_double_quote
    }
}

/// Redact an accounted statement using the grammar supplied by the operation.
pub fn redact_sql_with_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_sql_for_grammar(text, grammar)
}

/// Redact SQL statements under the grammar (S1–S8, N1–N3), failing closed to `"…"` on any resource limit.
pub fn redact_sql_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_sql_checked(text, grammar).unwrap_or_else(|_| crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact SQL statements under the grammar, returning a typed limit error when a resource cap is exceeded.
pub fn redact_sql_checked(text: &str, grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    redact_statements_checked(text, grammar)
}

/// Redact SQL statements under the grammar; all modeled modes in `grammar.modes` are scanned in lock-step (S8).
pub fn redact_sql_in_mode_for_grammar(text: &str, grammar: &GrammarProfile, _ansi_quotes: bool) -> String {
    redact_sql_for_grammar(text, grammar)
}

/// Redact a SQL expression (plan predicate, index/partition expression, filter, default, check constraint)
/// under the grammar, failing closed to `"…"` when a resource limit is exceeded (S9).
pub fn redact_expression_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_expression_checked(text, grammar).unwrap_or_else(|_| crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact a SQL expression under the grammar, returning a typed limit error when a resource cap is exceeded (S9).
pub fn redact_expression_checked(text: &str, _grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    Ok(crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact prose under the grammar according to its declared source; there is no default source.
/// `ProseSource::Engine` always returns the withheld placeholder whole.
pub fn redact_prose_for_grammar(text: &str, grammar: &GrammarProfile, source: ProseSource) -> String {
    redact_prose_checked(text, grammar, source).unwrap_or_else(|_| crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact prose under the grammar according to its declared source, returning a typed limit error on overflow.
pub fn redact_prose_checked(text: &str, grammar: &GrammarProfile, source: ProseSource) -> Result<String, RedactLimit> {
    if matches!(source, ProseSource::Engine) {
        return Ok(crate::REDACTED_PLACEHOLDER.to_owned());
    }
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    Ok(redact_prose_spans(text, grammar, false, false))
}

pub fn redact_prose_in_mode_for_grammar(
    text: &str,
    grammar: &GrammarProfile,
    ansi_quotes: bool,
    source: ProseSource,
) -> String {
    if matches!(source, ProseSource::Engine) {
        return crate::REDACTED_PLACEHOLDER.to_owned();
    }
    redact_prose_spans(text, grammar, ansi_quotes, false)
}

/// Keep existing code-span masking. An unmarked literal makes the whole label unfit to share.
pub fn redact_finding_label_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_prose_spans(text, grammar, false, true)
}

// ---------------------------------------------------------------------------
// Lock-step multi-mode scanner (S8)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    kind: TokenKind<'a>,
}

#[derive(Clone, Copy, Debug)]
enum TokenKind<'a> {
    Whitespace(&'a str),
    LineComment(LineCommentKind),
    BlockComment,
    StringLiteral { pattern_mask: &'static str },
    AmbiguousDoubleQuote,
    QuotedIdentifier(&'a str),
    Marker(&'a str),
    MaskedValue,
    Word(&'a str),
    Semicolon,
    Punct(&'a str),
}

impl<'a> TokenKind<'a> {
    fn is_trivia(self) -> bool {
        matches!(self, Self::Whitespace(_) | Self::LineComment(_) | Self::BlockComment)
    }

    fn trivia_text(self) -> Option<&'a str> {
        match self {
            Self::Whitespace(ws) => Some(ws),
            Self::LineComment(LineCommentKind::Dash) => Some("-- …"),
            Self::LineComment(LineCommentKind::Hash) => Some("# …"),
            Self::LineComment(LineCommentKind::Slash) => Some("// …"),
            Self::BlockComment => Some("/* … */"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RawStep<'a> {
    Token(Token<'a>),
    Withhold,
    Eof,
}

#[derive(Clone, Copy, Debug)]
enum PeekNonTrivia<'a> {
    Token { buf_idx: usize, tok: Token<'a> },
    Withhold,
    Eof,
}

struct MultiModeScanner<'a, 'grammar> {
    grammar: &'grammar GrammarProfile,
    scanners: Vec<Scanner<'a, 'grammar>>,
    peek_buf: VecDeque<Token<'a>>,
    terminal: Option<TerminalState>,
    tokens_seen: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TerminalState {
    Withhold,
    Eof,
}

impl<'a, 'grammar> MultiModeScanner<'a, 'grammar> {
    fn new(text: &'a str, grammar: &'grammar GrammarProfile) -> Self {
        let scanners =
            grammar.modes.iter().map(|&mode| Scanner::new(text, ScanOptions::for_redact_mode(grammar, mode))).collect();
        Self { grammar, scanners, peek_buf: VecDeque::new(), terminal: None, tokens_seen: 0 }
    }

    #[cfg(test)]
    fn scanner_steps(&self) -> usize {
        self.scanners.iter().fold(0usize, |acc, s| acc.saturating_add(s.steps()))
    }

    fn pull_underlying(&mut self) -> Result<RawStep<'a>, RedactLimit> {
        if let Some(term) = self.terminal {
            return Ok(match term {
                TerminalState::Withhold => RawStep::Withhold,
                TerminalState::Eof => RawStep::Eof,
            });
        }
        let Some(first) = self.scanners[0].next_span() else {
            for scanner in &mut self.scanners[1..] {
                if scanner.next_span().is_some() {
                    self.terminal = Some(TerminalState::Withhold);
                    return Ok(RawStep::Withhold);
                }
            }
            self.terminal = Some(TerminalState::Eof);
            return Ok(RawStep::Eof);
        };

        let (start, end, first_span) = first;
        if !matches!(first_span, RawSpan::Whitespace(_)) {
            self.tokens_seen += 1;
            if self.tokens_seen > MAX_REDACT_TOKENS {
                return Err(RedactLimit::TooManyTokens);
            }
        }

        // Verify span 0 is closed and safe before comparing against other modes.
        if !span_is_closed_and_safe(first_span, self.grammar) {
            self.terminal = Some(TerminalState::Withhold);
            return Ok(RawStep::Withhold);
        }

        let mut saw_quoted_ident = matches!(first_span, RawSpan::QuotedIdentifier { .. });
        let mut saw_string_lit = matches!(first_span, RawSpan::StringLiteral { .. });
        let mut all_quote_or_string = saw_quoted_ident || saw_string_lit;

        for scanner in &mut self.scanners[1..] {
            let Some((s, e, other_span)) = scanner.next_span() else {
                self.terminal = Some(TerminalState::Withhold);
                return Ok(RawStep::Withhold);
            };
            if s != start || e != end || !span_is_closed_and_safe(other_span, self.grammar) {
                self.terminal = Some(TerminalState::Withhold);
                return Ok(RawStep::Withhold);
            }
            match other_span {
                RawSpan::QuotedIdentifier { .. } => saw_quoted_ident = true,
                RawSpan::StringLiteral { .. } => saw_string_lit = true,
                _ => all_quote_or_string = false,
            }
            if !all_quote_or_string && !same_exact_lexical_class(first_span, other_span) {
                self.terminal = Some(TerminalState::Withhold);
                return Ok(RawStep::Withhold);
            }
        }

        let kind = if all_quote_or_string {
            match (saw_quoted_ident, saw_string_lit) {
                (true, false) => match first_span {
                    RawSpan::QuotedIdentifier { raw, .. } => TokenKind::QuotedIdentifier(raw),
                    _ => unreachable!(),
                },
                (false, true) => match first_span {
                    RawSpan::StringLiteral { quote, body, .. } => {
                        TokenKind::StringLiteral { pattern_mask: string_literal_mask(quote, body) }
                    }
                    _ => unreachable!(),
                },
                (true, true) => {
                    let raw = match first_span {
                        RawSpan::QuotedIdentifier { raw, .. } | RawSpan::StringLiteral { raw, .. } => raw,
                        _ => unreachable!(),
                    };
                    if raw.starts_with('"') {
                        TokenKind::AmbiguousDoubleQuote
                    } else {
                        TokenKind::StringLiteral { pattern_mask: "'?'" }
                    }
                }
                (false, false) => unreachable!(),
            }
        } else {
            match first_span {
                RawSpan::Whitespace(ws) => TokenKind::Whitespace(ws),
                RawSpan::LineComment { kind, .. } => TokenKind::LineComment(kind),
                RawSpan::BlockComment { .. } => TokenKind::BlockComment,
                RawSpan::DollarString { .. } => TokenKind::StringLiteral { pattern_mask: "'?'" },
                RawSpan::Marker(m) => TokenKind::Marker(m),
                RawSpan::Number(_) | RawSpan::Guid(_) => TokenKind::MaskedValue,
                RawSpan::Word(w) => TokenKind::Word(w),
                RawSpan::Semicolon => TokenKind::Semicolon,
                RawSpan::Punct(p) => TokenKind::Punct(p),
                RawSpan::Placeholder(_)
                | RawSpan::OpaqueText(_)
                | RawSpan::StringLiteral { .. }
                | RawSpan::QuotedIdentifier { .. } => {
                    self.terminal = Some(TerminalState::Withhold);
                    return Ok(RawStep::Withhold);
                }
            }
        };

        Ok(RawStep::Token(Token { kind }))
    }

    fn ensure_buffered(&mut self, idx: usize) -> Result<RawStep<'a>, RedactLimit> {
        while self.peek_buf.len() <= idx {
            match self.pull_underlying()? {
                RawStep::Token(tok) => self.peek_buf.push_back(tok),
                other => return Ok(other),
            }
        }
        Ok(RawStep::Token(self.peek_buf[idx]))
    }

    fn peek(&mut self, idx: usize) -> Result<RawStep<'a>, RedactLimit> {
        self.ensure_buffered(idx)
    }

    fn pop(&mut self) -> Result<RawStep<'a>, RedactLimit> {
        if let Some(tok) = self.peek_buf.pop_front() {
            return Ok(RawStep::Token(tok));
        }
        self.pull_underlying()
    }

    /// Return the `nth` (0-indexed) non-trivia token starting from buffer position `from_buf_idx`.
    fn peek_non_trivia_from(&mut self, from_buf_idx: usize, nth: usize) -> Result<PeekNonTrivia<'a>, RedactLimit> {
        let mut idx = from_buf_idx;
        let mut seen = 0usize;
        loop {
            match self.ensure_buffered(idx)? {
                RawStep::Token(tok) => {
                    if !tok.kind.is_trivia() {
                        if seen == nth {
                            return Ok(PeekNonTrivia::Token { buf_idx: idx, tok });
                        }
                        seen += 1;
                    }
                    idx += 1;
                }
                RawStep::Withhold => return Ok(PeekNonTrivia::Withhold),
                RawStep::Eof => return Ok(PeekNonTrivia::Eof),
            }
        }
    }
}

fn span_is_closed_and_safe(span: RawSpan<'_>, grammar: &GrammarProfile) -> bool {
    match span {
        RawSpan::BlockComment { raw, closed, .. } => {
            closed && (grammar.nested_block_comments || !has_apparent_inner_block_opener(raw))
        }
        RawSpan::StringLiteral { closed, .. }
        | RawSpan::QuotedIdentifier { closed, .. }
        | RawSpan::DollarString { closed, .. } => closed,
        RawSpan::OpaqueText(_) | RawSpan::Placeholder(_) => false,
        _ => true,
    }
}

fn same_exact_lexical_class(a: RawSpan<'_>, b: RawSpan<'_>) -> bool {
    match (a, b) {
        (RawSpan::Whitespace(_), RawSpan::Whitespace(_))
        | (RawSpan::BlockComment { .. }, RawSpan::BlockComment { .. })
        | (RawSpan::DollarString { .. }, RawSpan::DollarString { .. })
        | (RawSpan::Marker(_), RawSpan::Marker(_))
        | (RawSpan::Guid(_), RawSpan::Guid(_))
        | (RawSpan::Number(_), RawSpan::Number(_))
        | (RawSpan::Word(_), RawSpan::Word(_))
        | (RawSpan::Semicolon, RawSpan::Semicolon)
        | (RawSpan::Punct(_), RawSpan::Punct(_)) => true,
        (RawSpan::LineComment { kind: ka, .. }, RawSpan::LineComment { kind: kb, .. }) => ka == kb,
        _ => false,
    }
}

/// Compute the four-way wildcard mask (`'?'`, `'%?'`, `'?%'`, `'%?%'`) used ONLY when a single-quoted
/// literal directly follows a grammar-declared pattern operator (S2); zero user bytes are ever copied.
fn string_literal_mask(quote: char, body: &str) -> &'static str {
    if quote != '\'' {
        return "'?'";
    }
    let starts_pct = body.starts_with('%');
    let ends_pct = body.chars().nth(1).is_some() && body.ends_with('%');
    match (starts_pct, ends_pct) {
        (true, true) => "'%?%'",
        (true, false) => "'%?'",
        (false, true) => "'?%'",
        (false, false) => "'?'",
    }
}

fn is_pattern_operator(grammar: &GrammarProfile, token: &str) -> bool {
    grammar.redact_pattern_operators.iter().any(|op| op.eq_ignore_ascii_case(token))
}

fn is_boolean_word(word: &str) -> bool {
    word.eq_ignore_ascii_case("true") || word.eq_ignore_ascii_case("false")
}

fn is_unquoted_hex_hash(word: &str) -> bool {
    word.len() >= 16 && word.bytes().all(|b| b.is_ascii_hexdigit()) && word.bytes().any(|b| b.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Per-statement emitter & N1 / N2 / N3 name qualification rules
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum StmtItem<'a> {
    Trivia(&'a str),
    Raw(&'a str),
    Dot(&'a str),
    Ellipsis,
    Word(&'a str),
    QuotedIdent(&'a str),
    AmbiguousDq,
}

impl<'a> StmtItem<'a> {
    fn is_chain_part(self) -> bool {
        matches!(self, Self::Word(_) | Self::QuotedIdent(_) | Self::Ellipsis | Self::AmbiguousDq)
    }

    fn text(self) -> &'a str {
        match self {
            Self::Trivia(s) | Self::Raw(s) | Self::Dot(s) | Self::Word(s) | Self::QuotedIdent(s) => s,
            Self::Ellipsis => "…",
            Self::AmbiguousDq => "\"?\"",
        }
    }
}

#[derive(Clone, Copy)]
enum ChainPart {
    Item(usize),
    Empty,
    Wildcard,
}

enum Segment {
    Single(usize),
    Chain { start: usize, end: usize, parts: Vec<ChainPart> },
}

fn flush_statement(items: &[StmtItem<'_>], grammar: &GrammarProfile, out: &mut String) {
    if items.is_empty() {
        return;
    }

    // Group items into singletons and dotted chains (skipping trivia around dots so `a . b . c` cannot evade N1/N2).
    let mut segments: Vec<Segment> = Vec::with_capacity(items.len());
    let mut i = 0usize;
    while i < items.len() {
        if !items[i].is_chain_part() {
            segments.push(Segment::Single(i));
            i += 1;
            continue;
        }

        let start = i;
        let mut end = i;
        let mut parts = vec![ChainPart::Item(i)];
        let mut cursor = i + 1;

        loop {
            let mut k = cursor;
            while k < items.len() && matches!(items[k], StmtItem::Trivia(_)) {
                k += 1;
            }
            let Some(StmtItem::Dot(dot_str)) = items.get(k).copied() else {
                break;
            };
            let is_triple_dot = dot_str.len() > 1;
            let mut m = k + 1;
            while m < items.len() && matches!(items[m], StmtItem::Trivia(_)) {
                m += 1;
            }
            match items.get(m).copied() {
                Some(item) if item.is_chain_part() => {
                    if is_triple_dot {
                        parts.push(ChainPart::Empty);
                        parts.push(ChainPart::Empty);
                    }
                    parts.push(ChainPart::Item(m));
                    end = m;
                    cursor = m + 1;
                }
                Some(StmtItem::Dot(_)) if !is_triple_dot => {
                    parts.push(ChainPart::Empty);
                    end = k;
                    cursor = k + 1;
                }
                Some(StmtItem::Raw("*")) if !is_triple_dot => {
                    parts.push(ChainPart::Wildcard);
                    end = m;
                    break;
                }
                _ => break,
            }
        }

        if parts.len() >= 2 {
            segments.push(Segment::Chain { start, end, parts });
            i = end + 1;
        } else {
            segments.push(Segment::Single(start));
            i = start + 1;
        }
    }

    // Pass 1 (N2 only): collect every identifier emitted as a 1-part name or as the last part of a dotted chain.
    let mut corroborated: HashSet<String> = HashSet::new();
    if grammar.two_part_relation_leads_with_database {
        for seg in &segments {
            match seg {
                Segment::Single(idx) => {
                    if let Some(norm) = item_n2_key(items[*idx], grammar) {
                        corroborated.insert(norm);
                    }
                }
                Segment::Chain { parts, .. } => {
                    if let Some(ChainPart::Item(last_idx)) = parts.last().copied()
                        && let Some(norm) = item_n2_key(items[last_idx], grammar)
                    {
                        corroborated.insert(norm);
                    }
                }
            }
        }
    }

    // Pass 2: emit segments applying N1, N2, and N3.
    for seg in segments {
        match seg {
            Segment::Single(idx) => out.push_str(items[idx].text()),
            Segment::Chain { start, end, parts } => {
                let has_empty = parts.iter().any(|p| matches!(p, ChainPart::Empty));
                if has_empty {
                    // N1: empty part in chain (`db..t`, `srv..dbo.orders`, `srv...orders`) keeps only the last part.
                    match parts.last().copied() {
                        Some(ChainPart::Item(last_idx)) => {
                            out.push_str("….");
                            out.push_str(items[last_idx].text());
                        }
                        Some(ChainPart::Wildcard) => {
                            out.push_str("….*");
                        }
                        _ => {
                            out.push('…');
                        }
                    }
                } else if parts.len() >= 3 {
                    // N1: 3+ parts keeps last two parts behind a single `…` (idempotent when part 0 is `…`).
                    let second_last = match parts[parts.len() - 2] {
                        ChainPart::Item(idx) => items[idx].text(),
                        ChainPart::Empty | ChainPart::Wildcard => unreachable!(),
                    };
                    let last = match parts[parts.len() - 1] {
                        ChainPart::Item(idx) => items[idx].text(),
                        ChainPart::Wildcard => "*",
                        ChainPart::Empty => unreachable!(),
                    };
                    out.push_str("….");
                    out.push_str(second_last);
                    out.push('.');
                    out.push_str(last);
                } else {
                    // Exactly 2 parts: `[p0, p1]`.
                    let ChainPart::Item(p0_idx) = parts[0] else {
                        out.push('…');
                        continue;
                    };
                    let p0 = items[p0_idx];
                    let p1_text = match parts[1] {
                        ChainPart::Item(idx) => items[idx].text(),
                        ChainPart::Wildcard => "*",
                        ChainPart::Empty => unreachable!(),
                    };
                    match p0 {
                        StmtItem::Ellipsis => {
                            out.push_str("….");
                            out.push_str(p1_text);
                        }
                        StmtItem::AmbiguousDq => {
                            out.push_str("\"?\".");
                            out.push_str(p1_text);
                        }
                        _ if !grammar.two_part_relation_leads_with_database => {
                            // N3: schema-leading 2-part names are kept verbatim.
                            for item in &items[start..=end] {
                                out.push_str(item.text());
                            }
                        }
                        _ => {
                            // N2: database-leading 2-part names keep leading part only if built-in or corroborated.
                            let keep = item_n2_key(p0, grammar).is_some_and(|key| {
                                grammar
                                    .redact_two_part_builtin_qualifiers
                                    .iter()
                                    .any(|builtin| builtin.eq_ignore_ascii_case(&key))
                                    || corroborated.contains(&key)
                            });
                            if keep {
                                for item in &items[start..=end] {
                                    out.push_str(item.text());
                                }
                            } else {
                                out.push_str("….");
                                out.push_str(p1_text);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn item_n2_key(item: StmtItem<'_>, grammar: &GrammarProfile) -> Option<String> {
    let raw = match item {
        StmtItem::Word(w) => w.to_owned(),
        StmtItem::QuotedIdent(q) => unquote_ident_for_n2(q, grammar),
        _ => return None,
    };
    if grammar.catalog_identifier_case_may_be_ambiguous || grammar.lowercase_bare_catalog_identifiers {
        Some(raw.to_ascii_lowercase())
    } else {
        Some(raw)
    }
}

fn unquote_ident_for_n2(raw: &str, grammar: &GrammarProfile) -> String {
    if let Some(inner) = raw.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        return unescape_delimited(inner, '`', grammar.backtick_identifier_backslash_escapes);
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unescape_delimited(inner, '"', grammar.double_quoted_identifier_backslash_escapes);
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.replace("]]", "]");
    }
    if let Some(quotes) = grammar.unicode_quotes.as_ref()
        && let Some(inner) = raw.strip_prefix(quotes.identifier.0).and_then(|s| s.strip_suffix(quotes.identifier.1))
    {
        return inner.to_owned();
    }
    raw.to_owned()
}

fn unescape_delimited(inner: &str, close: char, backslash: bool) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if backslash && c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else if c == close && chars.peek() == Some(&close) {
            chars.next();
            out.push(close);
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Statement Redactor v2 (S1–S8, N1–N3)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ActiveStmtState {
    paren_depth: usize,
    #[cfg(test)]
    max_paren_depth: usize,
    prev_was_dot: bool,
    prev_allows_null: bool,
    prev_was_pattern_op: bool,
    prev_word: Option<&'static str>,
    update_awaits_set: bool,
    is_update_first_token: bool,
    is_alter_table: bool,
    drop_awaits_if: bool,
    is_insert: bool,
    is_merge: bool,
    cte_awaits_main: bool,
    insert_awaits_source: bool,
    create_view_awaits_as_select: bool,
    case_depth_0: usize,
    prev_was_set_op: bool,
}

impl ActiveStmtState {
    fn from_template_lead(lead_upper: &str) -> Self {
        let mut s = Self::default();
        match lead_upper {
            "UPDATE" => {
                s.update_awaits_set = true;
                s.is_update_first_token = true;
            }
            "WITH" => {
                s.cte_awaits_main = true;
            }
            "INSERT" => {
                s.is_insert = true;
                s.insert_awaits_source = true;
            }
            "MERGE" => {
                s.is_merge = true;
            }
            _ => {}
        }
        s
    }

    fn from_ddl(verb_upper: &str, kind_upper: &str) -> Self {
        let mut s = Self::default();
        s.is_alter_table = verb_upper == "ALTER" && kind_upper == "TABLE";
        s.drop_awaits_if = verb_upper == "DROP";
        s.create_view_awaits_as_select = verb_upper == "CREATE" && matches!(kind_upper, "VIEW" | "MATERIALIZED VIEW");
        s
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CutMode {
    ToTerminator,
    ToEof,
}

struct StatementRun {
    out: String,
    #[cfg(test)]
    max_paren_depth: usize,
    #[cfg(test)]
    scanner_steps: usize,
}

fn redact_statements_checked(text: &str, grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    Ok(run_statements_checked(text, grammar)?.out)
}

fn run_statements_checked(text: &str, grammar: &GrammarProfile) -> Result<StatementRun, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    if grammar.modes.is_empty() {
        return Ok(StatementRun {
            out: crate::REDACTED_PLACEHOLDER.to_owned(),
            #[cfg(test)]
            max_paren_depth: 0,
            #[cfg(test)]
            scanner_steps: 0,
        });
    }

    let mut scanner = MultiModeScanner::new(text, grammar);
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut prev_was_line_start = true;
    #[cfg(test)]
    let mut max_paren_depth = 0usize;

    loop {
        // 1. Emit leading trivia before the next statement.
        let lead_result = emit_leading_trivia(&mut scanner, &mut out, &mut prev_was_line_start)?;
        match lead_result {
            LeadingOutcome::Eof => break,
            LeadingOutcome::Withhold => {
                push_withhold_ellipsis(&mut out);
                break;
            }
            LeadingOutcome::Semicolon => {
                out.push(';');
                prev_was_line_start = false;
                continue;
            }
            LeadingOutcome::Ready => {}
        }

        // Check for standalone batch terminator line (`GO` on MSSQL) between statements.
        if is_peek_standalone_batch_terminator(&mut scanner, grammar, prev_was_line_start)? {
            let RawStep::Token(tok) = scanner.pop()? else { unreachable!() };
            if let TokenKind::Word(w) = tok.kind {
                out.push_str(w);
            }
            prev_was_line_start = false;
            continue;
        }

        // 2. Classify and run one statement.
        let mut items: Vec<StmtItem<'_>> = Vec::new();
        let class = classify_statement(&mut scanner, grammar, &mut items, &mut prev_was_line_start)?;
        match class {
            StmtClass::Withhold => {
                flush_statement(&items, grammar, &mut out);
                push_withhold_ellipsis(&mut out);
                break;
            }
            StmtClass::Cut { prefix, mode } => {
                if let Some(lead) = prefix {
                    out.push_str(&lead);
                    out.push_str(" …");
                } else {
                    out.push('…');
                }
                match mode {
                    CutMode::ToEof => {
                        // Raw non-SQL payload (e.g. COPY ... FROM STDIN) withholds to EOF.
                        break;
                    }
                    CutMode::ToTerminator => {
                        match skip_until_terminator(&mut scanner, grammar, &mut prev_was_line_start)? {
                            SkipOutcome::Eof => break,
                            SkipOutcome::Withhold => break,
                            SkipOutcome::Semicolon => {
                                out.push(';');
                                prev_was_line_start = false;
                            }
                            SkipOutcome::BatchTerminator(ws_before, word) => {
                                out.push_str(ws_before);
                                out.push_str(word);
                                prev_was_line_start = false;
                            }
                        }
                    }
                }
            }
            StmtClass::Template(mut state) => {
                let outcome =
                    run_template_statement(&mut scanner, grammar, &mut state, &mut items, &mut prev_was_line_start)?;
                #[cfg(test)]
                {
                    max_paren_depth = max_paren_depth.max(state.max_paren_depth);
                }
                flush_statement(&items, grammar, &mut out);
                match outcome {
                    TemplateOutcome::Eof => break,
                    TemplateOutcome::Withhold => {
                        push_withhold_ellipsis(&mut out);
                        break;
                    }
                    TemplateOutcome::Semicolon => {
                        out.push(';');
                        prev_was_line_start = false;
                    }
                    TemplateOutcome::BatchTerminator(word) => {
                        out.push_str(word);
                        prev_was_line_start = false;
                    }
                    TemplateOutcome::ImplicitBoundary => {
                        // Next loop iteration classifies the new statement starting at the peeked boundary word.
                    }
                    TemplateOutcome::CutClause(mode) => {
                        push_withhold_ellipsis(&mut out);
                        match mode {
                            CutMode::ToEof => break,
                            CutMode::ToTerminator => {
                                match skip_until_terminator(&mut scanner, grammar, &mut prev_was_line_start)? {
                                    SkipOutcome::Eof | SkipOutcome::Withhold => break,
                                    SkipOutcome::Semicolon => {
                                        out.push(';');
                                        prev_was_line_start = false;
                                    }
                                    SkipOutcome::BatchTerminator(ws_before, word) => {
                                        out.push_str(ws_before);
                                        out.push_str(word);
                                        prev_was_line_start = false;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(StatementRun {
        out,
        #[cfg(test)]
        max_paren_depth,
        #[cfg(test)]
        scanner_steps: scanner.scanner_steps(),
    })
}

fn push_withhold_ellipsis(out: &mut String) {
    if !out.ends_with('…') {
        out.push('…');
    }
}

enum LeadingOutcome {
    Eof,
    Withhold,
    Semicolon,
    Ready,
}

fn emit_leading_trivia<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    out: &mut String,
    prev_was_line_start: &mut bool,
) -> Result<LeadingOutcome, RedactLimit> {
    loop {
        match scanner.peek(0)? {
            RawStep::Eof => return Ok(LeadingOutcome::Eof),
            RawStep::Withhold => return Ok(LeadingOutcome::Withhold),
            RawStep::Token(tok) if tok.kind.is_trivia() => {
                let _ = scanner.pop()?;
                update_line_start(tok.kind, prev_was_line_start);
                if let Some(text) = tok.kind.trivia_text() {
                    out.push_str(text);
                }
            }
            RawStep::Token(tok) if matches!(tok.kind, TokenKind::Semicolon) => {
                let _ = scanner.pop()?;
                return Ok(LeadingOutcome::Semicolon);
            }
            RawStep::Token(_) => return Ok(LeadingOutcome::Ready),
        }
    }
}

fn update_line_start(kind: TokenKind<'_>, prev_was_line_start: &mut bool) {
    match kind {
        TokenKind::Whitespace(ws) => {
            if ws.contains(['\n', '\r']) {
                *prev_was_line_start = true;
            }
        }
        _ => *prev_was_line_start = false,
    }
}

fn is_peek_standalone_batch_terminator(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    prev_was_line_start: bool,
) -> Result<bool, RedactLimit> {
    let Some(batch_word) = grammar.redact_batch_terminator else {
        return Ok(false);
    };
    if !prev_was_line_start {
        return Ok(false);
    }
    let RawStep::Token(tok) = scanner.peek(0)? else {
        return Ok(false);
    };
    let TokenKind::Word(w) = tok.kind else {
        return Ok(false);
    };
    if !w.eq_ignore_ascii_case(batch_word) {
        return Ok(false);
    }
    // Followed by EOF, newline whitespace, or horizontal whitespace then newline/comment/EOF.
    match scanner.peek(1)? {
        RawStep::Eof => Ok(true),
        RawStep::Token(Token { kind: TokenKind::Whitespace(ws) }) => {
            if ws.contains(['\n', '\r']) {
                return Ok(true);
            }
            Ok(matches!(scanner.peek(2)?, RawStep::Eof | RawStep::Token(Token { kind: TokenKind::LineComment(_) })))
        }
        RawStep::Token(Token { kind: TokenKind::LineComment(_) }) => Ok(true),
        _ => Ok(false),
    }
}

enum StmtClass {
    Template(ActiveStmtState),
    Cut { prefix: Option<String>, mode: CutMode },
    Withhold,
}

fn classify_statement<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
) -> Result<StmtClass, RedactLimit> {
    let RawStep::Token(first_tok) = scanner.peek(0)? else {
        return Ok(StmtClass::Withhold);
    };

    // Optional MSSQL parameter declaration header: `(@P1 int, @P2 nvarchar(4000))SELECT ...`.
    if grammar.redact_parameter_header
        && matches!(first_tok.kind, TokenKind::Punct("("))
        && matches!(
            scanner.peek_non_trivia_from(1, 0)?,
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Marker(m) }, .. }
                if m.starts_with('@') && !m.starts_with("@@")
        )
    {
        return classify_after_parameter_header(scanner, grammar, items, prev_was_line_start);
    }

    classify_statement_core(scanner, grammar, items, prev_was_line_start, 0)
}

fn classify_after_parameter_header<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
) -> Result<StmtClass, RedactLimit> {
    let mut header_items: Vec<StmtItem<'a>> = Vec::new();
    let mut depth = 0usize;
    loop {
        match scanner.pop()? {
            RawStep::Withhold | RawStep::Eof => return Ok(StmtClass::Withhold),
            RawStep::Token(tok) => {
                update_line_start(tok.kind, prev_was_line_start);
                match tok.kind {
                    TokenKind::Semicolon => return Ok(StmtClass::Withhold),
                    TokenKind::Punct("(") => {
                        depth += 1;
                        if depth > MAX_REDACT_PAREN_DEPTH {
                            return Err(RedactLimit::NestingTooDeep);
                        }
                        header_items.push(StmtItem::Raw("("));
                    }
                    TokenKind::Punct(")") => {
                        depth = depth.saturating_sub(1);
                        header_items.push(StmtItem::Raw(")"));
                        if depth == 0 {
                            break;
                        }
                    }
                    other => {
                        if is_external_relation_call_head(other, grammar)
                            && matches!(
                                scanner.peek_non_trivia_from(0, 0)?,
                                PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
                            )
                        {
                            return Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator });
                        }
                        push_value_token(other, false, false, &mut header_items);
                    }
                }
            }
        }
    }
    // Consume trivia between the parameter header and the body statement.
    loop {
        match scanner.peek(0)? {
            RawStep::Withhold => return Ok(StmtClass::Withhold),
            RawStep::Eof => return Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator }),
            RawStep::Token(tok) if tok.kind.is_trivia() => {
                let _ = scanner.pop()?;
                update_line_start(tok.kind, prev_was_line_start);
                if let Some(t) = tok.kind.trivia_text() {
                    header_items.push(StmtItem::Trivia(t));
                }
            }
            _ => break,
        }
    }
    let mut body_items: Vec<StmtItem<'a>> = Vec::new();
    let body_class = classify_statement_core(scanner, grammar, &mut body_items, prev_was_line_start, 0)?;
    match body_class {
        StmtClass::Template(state) => {
            items.extend(header_items);
            items.extend(body_items);
            Ok(StmtClass::Template(state))
        }
        other => Ok(other),
    }
}

fn classify_statement_core<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
    initial_paren_depth: usize,
) -> Result<StmtClass, RedactLimit> {
    let RawStep::Token(first) = scanner.peek(0)? else {
        return Ok(StmtClass::Withhold);
    };

    // Leading `(` before a template query (`(SELECT ...) UNION (SELECT ...)`).
    if matches!(first.kind, TokenKind::Punct("(")) {
        let mut depth = initial_paren_depth;
        let mut lead_buf: Vec<StmtItem<'a>> = Vec::new();
        loop {
            match scanner.peek(0)? {
                RawStep::Withhold => return Ok(StmtClass::Withhold),
                RawStep::Eof => return Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator }),
                RawStep::Token(tok) if matches!(tok.kind, TokenKind::Punct("(")) => {
                    let _ = scanner.pop()?;
                    *prev_was_line_start = false;
                    depth += 1;
                    if depth > MAX_REDACT_PAREN_DEPTH {
                        return Err(RedactLimit::NestingTooDeep);
                    }
                    lead_buf.push(StmtItem::Raw("("));
                }
                RawStep::Token(tok) if tok.kind.is_trivia() => {
                    let _ = scanner.pop()?;
                    update_line_start(tok.kind, prev_was_line_start);
                    if let Some(t) = tok.kind.trivia_text() {
                        lead_buf.push(StmtItem::Trivia(t));
                    }
                }
                RawStep::Token(tok) => {
                    if let TokenKind::Word(w) = tok.kind
                        && is_template_lead(grammar, w)
                    {
                        let _ = scanner.pop()?;
                        *prev_was_line_start = false;
                        items.extend(lead_buf);
                        items.push(StmtItem::Word(w));
                        let mut state = ActiveStmtState::from_template_lead(&w.to_ascii_uppercase());
                        state.paren_depth = depth;
                        #[cfg(test)]
                        {
                            state.max_paren_depth = depth;
                        }
                        return Ok(StmtClass::Template(state));
                    }
                    return Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator });
                }
            }
        }
    }

    let TokenKind::Word(first_word) = first.kind else {
        return Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator });
    };

    // EXPLAIN with closed per-grammar option forms followed by a template statement.
    if first_word.eq_ignore_ascii_case("EXPLAIN")
        && (!grammar.redact_explain_forms.is_empty() || !grammar.redact_explain_paren_options.is_empty())
    {
        return classify_explain(scanner, grammar, items, prev_was_line_start);
    }

    // CREATE / ALTER / DROP with closed per-grammar modifiers and allowed schema DDL kinds.
    if first_word.eq_ignore_ascii_case("CREATE")
        || first_word.eq_ignore_ascii_case("ALTER")
        || first_word.eq_ignore_ascii_case("DROP")
    {
        return classify_ddl(scanner, grammar, items, prev_was_line_start);
    }

    // Standard template statement verbs (SELECT, WITH, INSERT, UPDATE, DELETE, MERGE, REPLACE, VALUES, TABLE).
    if is_template_lead(grammar, first_word) {
        let _ = scanner.pop()?;
        *prev_was_line_start = false;
        items.push(StmtItem::Word(first_word));
        let mut state = ActiveStmtState::from_template_lead(&first_word.to_ascii_uppercase());
        state.paren_depth = initial_paren_depth;
        #[cfg(test)]
        {
            state.max_paren_depth = initial_paren_depth;
        }
        return Ok(StmtClass::Template(state));
    }

    // Known non-template statement verbs (emit declared canonical spelling, NEVER input bytes).
    if let Some((canonical, is_copy)) = match_known_non_template_lead(scanner, grammar)? {
        let mode = if is_copy { CutMode::ToEof } else { CutMode::ToTerminator };
        return Ok(StmtClass::Cut { prefix: Some(canonical), mode });
    }

    // Unrecognized first token: emit bare `…` (zero input bytes echoed).
    Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator })
}

fn is_template_lead(grammar: &GrammarProfile, word: &str) -> bool {
    grammar.redact_template_leads.iter().any(|lead| lead.eq_ignore_ascii_case(word))
}

fn classify_explain<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
) -> Result<StmtClass, RedactLimit> {
    // Check parenthesized options: `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) <template>`.
    if !grammar.redact_explain_paren_options.is_empty()
        && let PeekNonTrivia::Token { buf_idx: open_idx, tok: Token { kind: TokenKind::Punct("(") } } =
            scanner.peek_non_trivia_from(1, 0)?
    {
        if let Some(close_idx) = validate_explain_paren_options(scanner, grammar, open_idx)?
            && next_is_template_start(scanner, grammar, close_idx + 1)?
        {
            // Consume `EXPLAIN ... )` and intervening trivia, then classify the inner template statement.
            for _ in 0..=close_idx {
                let RawStep::Token(tok) = scanner.pop()? else { unreachable!() };
                update_line_start(tok.kind, prev_was_line_start);
                push_value_token(tok.kind, false, false, items);
            }
            consume_trivia_into(scanner, items, prev_was_line_start)?;
            return classify_statement_core(scanner, grammar, items, prev_was_line_start, 0);
        }
        return Ok(StmtClass::Cut { prefix: Some("EXPLAIN".to_owned()), mode: CutMode::ToTerminator });
    }

    // Check unparenthesized closed option forms (longest first).
    let mut forms: Vec<&[&str]> = grammar.redact_explain_forms.to_vec();
    forms.sort_by(|a, b| b.len().cmp(&a.len()));
    for form in forms {
        if let Some(after_idx) = match_token_sequence(scanner, 1, form)?
            && next_is_template_start(scanner, grammar, after_idx)?
        {
            for _ in 0..after_idx {
                let RawStep::Token(tok) = scanner.pop()? else { unreachable!() };
                update_line_start(tok.kind, prev_was_line_start);
                push_value_token(tok.kind, false, false, items);
            }
            consume_trivia_into(scanner, items, prev_was_line_start)?;
            return classify_statement_core(scanner, grammar, items, prev_was_line_start, 0);
        }
    }

    Ok(StmtClass::Cut { prefix: Some("EXPLAIN".to_owned()), mode: CutMode::ToTerminator })
}

const EXPLAIN_OPTION_VALUES: &[&str] = &["TRUE", "FALSE", "ON", "OFF", "TEXT", "XML", "JSON", "YAML", "NONE", "BINARY"];

fn validate_explain_paren_options(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    open_idx: usize,
) -> Result<Option<usize>, RedactLimit> {
    let mut idx = open_idx + 1;
    let mut expecting_name = true;
    let mut saw_value = false;
    loop {
        match scanner.peek(idx)? {
            RawStep::Withhold | RawStep::Eof => return Ok(None),
            RawStep::Token(tok) if tok.kind.is_trivia() => {
                idx += 1;
            }
            RawStep::Token(Token { kind: TokenKind::Punct(")") }) => {
                return Ok((!expecting_name).then_some(idx));
            }
            RawStep::Token(Token { kind: TokenKind::Punct(",") }) => {
                if expecting_name {
                    return Ok(None);
                }
                expecting_name = true;
                saw_value = false;
                idx += 1;
            }
            RawStep::Token(Token { kind: TokenKind::Word(w) }) => {
                if expecting_name {
                    if !grammar.redact_explain_paren_options.iter().any(|opt| opt.eq_ignore_ascii_case(w)) {
                        return Ok(None);
                    }
                    expecting_name = false;
                    idx += 1;
                } else if !saw_value && EXPLAIN_OPTION_VALUES.iter().any(|v| v.eq_ignore_ascii_case(w)) {
                    saw_value = true;
                    idx += 1;
                } else {
                    return Ok(None);
                }
            }
            RawStep::Token(Token { kind: TokenKind::Marker("?") }) => {
                if !expecting_name && !saw_value {
                    saw_value = true;
                    idx += 1;
                } else {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        }
    }
}

fn match_token_sequence(
    scanner: &mut MultiModeScanner<'_, '_>,
    start_buf_idx: usize,
    seq: &[&str],
) -> Result<Option<usize>, RedactLimit> {
    let mut cur = start_buf_idx;
    for &expected in seq {
        let PeekNonTrivia::Token { buf_idx, tok } = scanner.peek_non_trivia_from(cur, 0)? else {
            return Ok(None);
        };
        let matched = match tok.kind {
            TokenKind::Word(w) => w.eq_ignore_ascii_case(expected),
            TokenKind::Punct(p) => p == expected,
            _ => false,
        };
        if !matched {
            return Ok(None);
        }
        cur = buf_idx + 1;
    }
    Ok(Some(cur))
}

fn next_is_template_start(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    from_buf_idx: usize,
) -> Result<bool, RedactLimit> {
    let mut cur = from_buf_idx;
    loop {
        match scanner.peek_non_trivia_from(cur, 0)? {
            PeekNonTrivia::Token { buf_idx, tok: Token { kind: TokenKind::Punct("(") } } => {
                cur = buf_idx + 1;
            }
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Word(w) }, .. } => {
                return Ok(is_template_lead(grammar, w));
            }
            _ => return Ok(false),
        }
    }
}

fn classify_ddl<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
) -> Result<StmtClass, RedactLimit> {
    let RawStep::Token(Token { kind: TokenKind::Word(verb) }) = scanner.peek(0)? else {
        unreachable!();
    };
    let verb_upper = verb.to_ascii_uppercase();
    let mut cur = 1usize;

    // Match zero or more modifiers strictly from `grammar.redact_ddl_modifiers`.
    for _ in 0..8 {
        let mut matched_modifier = false;
        for &modifier in grammar.redact_ddl_modifiers {
            if let Some((first_m, second_m)) = modifier.split_once(' ') {
                if let Some(after) = match_token_sequence(scanner, cur, &[first_m, second_m])? {
                    cur = after;
                    matched_modifier = true;
                    break;
                }
            } else if let Some(after) = match_token_sequence(scanner, cur, &[modifier])? {
                cur = after;
                matched_modifier = true;
                break;
            }
        }
        if !matched_modifier {
            break;
        }
    }

    // Check the next non-trivia token(s) against the closed set of template DDL object kinds.
    let kind_match = if let Some(after) = match_token_sequence(scanner, cur, &["MATERIALIZED", "VIEW"])? {
        Some(("MATERIALIZED VIEW", after))
    } else if let Some(after) = match_token_sequence(scanner, cur, &["TABLE"])? {
        Some(("TABLE", after))
    } else if let Some(after) = match_token_sequence(scanner, cur, &["INDEX"])? {
        Some(("INDEX", after))
    } else if let Some(after) = match_token_sequence(scanner, cur, &["VIEW"])? {
        Some(("VIEW", after))
    } else if let Some(after) = match_token_sequence(scanner, cur, &["SEQUENCE"])? {
        Some(("SEQUENCE", after))
    } else {
        None
    };

    if let Some((kind_upper, after_kind)) = kind_match {
        for _ in 0..after_kind {
            let RawStep::Token(tok) = scanner.pop()? else { unreachable!() };
            update_line_start(tok.kind, prev_was_line_start);
            push_value_token(tok.kind, false, false, items);
        }
        return Ok(StmtClass::Template(ActiveStmtState::from_ddl(&verb_upper, kind_upper)));
    }

    // Non-template DDL (e.g. CREATE DEFINER, CREATE FOREIGN TABLE, CREATE LOGIN, ALTER SYSTEM): cut class.
    if let Some((canonical, is_copy)) = match_known_non_template_lead(scanner, grammar)? {
        let mode = if is_copy { CutMode::ToEof } else { CutMode::ToTerminator };
        return Ok(StmtClass::Cut { prefix: Some(canonical), mode });
    }
    Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator })
}

fn match_known_non_template_lead(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
) -> Result<Option<(String, bool)>, RedactLimit> {
    let mut best: Option<&[&str]> = None;
    for &lead in grammar.redact_known_non_template_leads {
        if best.is_some_and(|b| b.len() >= lead.len()) {
            continue;
        }
        if match_token_sequence(scanner, 0, lead)?.is_some() {
            best = Some(lead);
        }
    }
    Ok(best.map(|lead| {
        let is_copy = lead.len() == 1 && lead[0].eq_ignore_ascii_case("COPY");
        (lead.join(" "), is_copy)
    }))
}

fn consume_trivia_into<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
) -> Result<(), RedactLimit> {
    while let RawStep::Token(tok) = scanner.peek(0)? {
        if !tok.kind.is_trivia() {
            break;
        }
        let _ = scanner.pop()?;
        update_line_start(tok.kind, prev_was_line_start);
        if let Some(t) = tok.kind.trivia_text() {
            items.push(StmtItem::Trivia(t));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Active Template Statement Runner (S2, S3, S4, S6, S7, S8)
// ---------------------------------------------------------------------------

enum TemplateOutcome<'a> {
    Eof,
    Withhold,
    Semicolon,
    BatchTerminator(&'a str),
    ImplicitBoundary,
    CutClause(CutMode),
}

fn run_template_statement<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    state: &mut ActiveStmtState,
    items: &mut Vec<StmtItem<'a>>,
    prev_was_line_start: &mut bool,
) -> Result<TemplateOutcome<'a>, RedactLimit> {
    loop {
        if is_peek_standalone_batch_terminator(scanner, grammar, *prev_was_line_start)? {
            let RawStep::Token(Token { kind: TokenKind::Word(w) }) = scanner.pop()? else { unreachable!() };
            return Ok(TemplateOutcome::BatchTerminator(w));
        }

        let next = scanner.peek(0)?;
        let tok = match next {
            RawStep::Eof => return Ok(TemplateOutcome::Eof),
            RawStep::Withhold => return Ok(TemplateOutcome::Withhold),
            RawStep::Token(tok) => tok,
        };

        if matches!(tok.kind, TokenKind::Semicolon) {
            let _ = scanner.pop()?;
            return Ok(TemplateOutcome::Semicolon);
        }

        if tok.kind.is_trivia() {
            let _ = scanner.pop()?;
            update_line_start(tok.kind, prev_was_line_start);
            if let Some(t) = tok.kind.trivia_text() {
                items.push(StmtItem::Trivia(t));
            }
            continue;
        }

        // S7: External relation functions cut at ANY paren depth (`name (`), bare or quoted.
        if is_external_relation_call_head(tok.kind, grammar)
            && matches!(
                scanner.peek_non_trivia_from(1, 0)?,
                PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
            )
        {
            return Ok(TemplateOutcome::CutClause(CutMode::ToTerminator));
        }

        // S7: Cut clauses at paren depth 0, never after `.`.
        if state.paren_depth == 0
            && !state.prev_was_dot
            && let TokenKind::Word(_) = tok.kind
            && let Some(cut_mode) = match_cut_clause(scanner, grammar, state)?
        {
            return Ok(TemplateOutcome::CutClause(cut_mode));
        }

        // S6: Implicit statement boundaries at paren depth 0, never after `.` (MSSQL).
        if state.paren_depth == 0
            && !state.prev_was_dot
            && !grammar.redact_implicit_boundary_words.is_empty()
            && let TokenKind::Word(w) = tok.kind
        {
            // T-SQL GOTO label (`my_secret_label:`): bare word immediately followed by single `:` at depth 0.
            if matches!(scanner.peek(1)?, RawStep::Token(Token { kind: TokenKind::Punct(":") })) {
                return Ok(TemplateOutcome::CutClause(CutMode::ToTerminator));
            }
            if starts_implicit_statement(scanner, grammar, state, w)? {
                return Ok(TemplateOutcome::ImplicitBoundary);
            }
        }

        // Consume the token and update statement state.
        let _ = scanner.pop()?;
        *prev_was_line_start = false;
        state.drop_awaits_if = false;

        match tok.kind {
            TokenKind::Punct("(") => {
                state.paren_depth += 1;
                if state.paren_depth > MAX_REDACT_PAREN_DEPTH {
                    return Err(RedactLimit::NestingTooDeep);
                }
                #[cfg(test)]
                {
                    state.max_paren_depth = state.max_paren_depth.max(state.paren_depth);
                }
                items.push(StmtItem::Raw("("));
                state.prev_was_dot = false;
                state.prev_allows_null = false;
                state.prev_was_pattern_op = false;
                state.prev_word = None;
                state.is_update_first_token = false;
            }
            TokenKind::Punct(")") => {
                state.paren_depth = state.paren_depth.saturating_sub(1);
                items.push(StmtItem::Raw(")"));
                state.prev_was_dot = false;
                state.prev_allows_null = false;
                state.prev_was_pattern_op = false;
                state.prev_word = None;
                state.is_update_first_token = false;
            }
            TokenKind::Punct(p) if p == "." || p == "..." => {
                items.push(StmtItem::Dot(p));
                state.prev_was_dot = true;
                state.prev_allows_null = false;
                state.prev_was_pattern_op = false;
                state.prev_word = None;
                state.is_update_first_token = false;
            }
            TokenKind::Punct("…") => {
                items.push(StmtItem::Ellipsis);
                state.prev_was_dot = false;
                state.prev_allows_null = false;
                state.prev_was_pattern_op = false;
                state.prev_word = None;
                state.is_update_first_token = false;
            }
            TokenKind::Word(w) => {
                if state.is_update_first_token && w.eq_ignore_ascii_case("STATISTICS") {
                    state.update_awaits_set = false;
                }
                state.is_update_first_token = false;

                if state.paren_depth == 0 && !state.prev_was_dot {
                    if w.eq_ignore_ascii_case("CASE") {
                        state.case_depth_0 += 1;
                    } else if w.eq_ignore_ascii_case("END") && state.case_depth_0 > 0 {
                        state.case_depth_0 -= 1;
                    }
                }

                let allow_null = state.prev_allows_null;
                let was_dot = state.prev_was_dot;
                push_value_token(tok.kind, allow_null, false, items);

                state.prev_was_dot = false;
                state.prev_allows_null = !was_dot && (w.eq_ignore_ascii_case("IS") || w.eq_ignore_ascii_case("NOT"));
                state.prev_was_pattern_op = !was_dot && is_pattern_operator(grammar, w);
                state.prev_was_set_op = !was_dot
                    && (w.eq_ignore_ascii_case("UNION")
                        || w.eq_ignore_ascii_case("EXCEPT")
                        || w.eq_ignore_ascii_case("INTERSECT")
                        || (state.prev_was_set_op && w.eq_ignore_ascii_case("ALL")));
                state.prev_word = if was_dot { None } else { intern_clause_word(w) };
            }
            other => {
                let was_dot = state.prev_was_dot;
                let allow_wildcard = state.prev_was_pattern_op;
                push_value_token(other, false, allow_wildcard, items);
                state.prev_was_dot = false;
                state.prev_allows_null = false;
                state.prev_was_pattern_op =
                    !was_dot && matches!(other, TokenKind::Punct(p) if is_pattern_operator(grammar, p));
                state.prev_word = None;
                state.is_update_first_token = false;
            }
        }
    }
}

fn intern_clause_word(word: &str) -> Option<&'static str> {
    const CLAUSE_WORDS: &[&str] =
        &["UNION", "EXCEPT", "INTERSECT", "ALL", "THEN", "ROW", "ROWS", "ON", "AS", "OR", "DROP", "CREATE", "ALTER"];
    CLAUSE_WORDS.iter().copied().find(|kw| kw.eq_ignore_ascii_case(word))
}

fn push_value_token<'a>(
    kind: TokenKind<'a>,
    allow_null: bool,
    allow_wildcard: bool,
    items: &mut Vec<StmtItem<'a>>,
) {
    match kind {
        TokenKind::Whitespace(_) | TokenKind::LineComment(_) | TokenKind::BlockComment => {
            if let Some(t) = kind.trivia_text() {
                items.push(StmtItem::Trivia(t));
            }
        }
        TokenKind::StringLiteral { pattern_mask } => {
            items.push(StmtItem::Raw(if allow_wildcard { pattern_mask } else { "'?'" }));
        }
        TokenKind::AmbiguousDoubleQuote => items.push(StmtItem::AmbiguousDq),
        TokenKind::QuotedIdentifier(raw) => items.push(StmtItem::QuotedIdent(raw)),
        TokenKind::Marker(raw) => items.push(StmtItem::Raw(raw)),
        TokenKind::MaskedValue => items.push(StmtItem::Raw("?")),
        TokenKind::Word(w) => {
            if is_boolean_word(w) || is_unquoted_hex_hash(w) || (w.eq_ignore_ascii_case("NULL") && !allow_null) {
                items.push(StmtItem::Raw("?"));
            } else {
                items.push(StmtItem::Word(w));
            }
        }
        TokenKind::Punct(p) if p == "." || p == "..." => items.push(StmtItem::Dot(p)),
        TokenKind::Punct("…") => items.push(StmtItem::Ellipsis),
        TokenKind::Punct(p) => items.push(StmtItem::Raw(p)),
        TokenKind::Semicolon => items.push(StmtItem::Raw(";")),
    }
}

fn is_external_relation_call_head(kind: TokenKind<'_>, grammar: &GrammarProfile) -> bool {
    match kind {
        TokenKind::Word(w) => matches_external_relation_function(grammar, w),
        TokenKind::QuotedIdentifier(raw) => {
            let unquoted = unquote_ident_for_n2(raw, grammar);
            matches_external_relation_function(grammar, &unquoted)
        }
        _ => false,
    }
}

fn matches_external_relation_function(grammar: &GrammarProfile, word: &str) -> bool {
    grammar.redact_external_relation_functions.iter().any(|entry| {
        if let Some(prefix) = entry.strip_suffix('*') {
            word.len() >= prefix.len() && word[..prefix.len()].eq_ignore_ascii_case(prefix)
        } else {
            word.eq_ignore_ascii_case(entry)
        }
    })
}

fn match_cut_clause(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    state: &ActiveStmtState,
) -> Result<Option<CutMode>, RedactLimit> {
    for &(words, requires_open_paren) in grammar.redact_cut_clauses {
        let Some(after_idx) = match_token_sequence(scanner, 0, words)? else {
            continue;
        };
        let next_is_open_paren = matches!(
            scanner.peek_non_trivia_from(after_idx, 0)?,
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
        );
        if requires_open_paren != next_is_open_paren {
            continue;
        }
        let is_raw_payload = (state.is_insert
            && grammar.insert_format_has_raw_payload
            && words.len() == 1
            && words[0].eq_ignore_ascii_case("FORMAT"))
            || (words.len() == 2 && words[0].eq_ignore_ascii_case("FROM") && words[1].eq_ignore_ascii_case("STDIN"));
        return Ok(Some(if is_raw_payload { CutMode::ToEof } else { CutMode::ToTerminator }));
    }
    Ok(None)
}

/// Evaluate S6 implicit statement boundary + its closed clause-level exceptions at paren depth 0.
fn starts_implicit_statement(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    state: &mut ActiveStmtState,
    word: &str,
) -> Result<bool, RedactLimit> {
    if !grammar.redact_implicit_boundary_words.iter().any(|kw| kw.eq_ignore_ascii_case(word)) {
        return Ok(false);
    }
    let upper = word.to_ascii_uppercase();
    let prev = state.prev_word.unwrap_or("");
    let next_non_trivia = scanner.peek_non_trivia_from(1, 0)?;

    let exempt = match upper.as_str() {
        "SET" => {
            if state.update_awaits_set {
                state.update_awaits_set = false;
                true
            } else {
                false
            }
        }
        "DROP" | "ADD" | "ENABLE" | "DISABLE" => state.is_alter_table,
        "IF" => state.drop_awaits_if,
        "END" | "ELSE" => state.case_depth_0 > 0,
        "FETCH" => matches!(prev, "ROW" | "ROWS"),
        "WITH" => match next_non_trivia {
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. } => true,
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Word(nw) }, .. } => {
                nw.eq_ignore_ascii_case("TIES") || nw.eq_ignore_ascii_case("CHECK") || nw.eq_ignore_ascii_case("GRANT")
            }
            _ => false,
        },
        "SELECT" => {
            if state.prev_was_set_op {
                true
            } else if state.cte_awaits_main {
                state.cte_awaits_main = false;
                true
            } else if state.insert_awaits_source {
                state.insert_awaits_source = false;
                true
            } else if state.create_view_awaits_as_select && prev == "AS" {
                state.create_view_awaits_as_select = false;
                true
            } else {
                false
            }
        }
        "INSERT" | "UPDATE" | "DELETE" | "MERGE" => {
            let merge_action = state.is_merge && prev == "THEN";
            let join_hint = upper == "MERGE"
                && matches!(
                    next_non_trivia,
                    PeekNonTrivia::Token { tok: Token { kind: TokenKind::Word(nw) }, .. }
                        if nw.eq_ignore_ascii_case("JOIN")
                );
            let fk_action = state.is_alter_table && prev == "ON" && matches!(upper.as_str(), "DELETE" | "UPDATE");
            let cte_dml = state.cte_awaits_main;
            if cte_dml {
                state.cte_awaits_main = false;
                if upper == "MERGE" {
                    state.is_merge = true;
                }
                if upper == "INSERT" {
                    state.is_insert = true;
                    state.insert_awaits_source = true;
                }
            }
            if upper == "UPDATE" && (merge_action || cte_dml) {
                state.update_awaits_set = true;
            }
            merge_action || join_hint || fk_action || cte_dml
        }
        _ => false,
    };

    Ok(!exempt)
}

enum SkipOutcome<'a> {
    Eof,
    Withhold,
    Semicolon,
    BatchTerminator(&'a str, &'a str),
}

/// Skip tokens in a cut statement through the multi-mode scanner until `;` or a standalone batch terminator (`GO`),
/// preserving S8 cross-semicolon withholding and `MAX_REDACT_TOKENS` accounting.
fn skip_until_terminator<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    prev_was_line_start: &mut bool,
) -> Result<SkipOutcome<'a>, RedactLimit> {
    let mut pending_nl_ws: &'a str = "";
    let mut paren_depth = 0usize;
    loop {
        if is_peek_standalone_batch_terminator(scanner, grammar, *prev_was_line_start)? {
            let RawStep::Token(Token { kind: TokenKind::Word(w) }) = scanner.pop()? else { unreachable!() };
            let ws = if pending_nl_ws.is_empty() { "\n" } else { pending_nl_ws };
            return Ok(SkipOutcome::BatchTerminator(ws, w));
        }
        match scanner.pop()? {
            RawStep::Eof => return Ok(SkipOutcome::Eof),
            RawStep::Withhold => return Ok(SkipOutcome::Withhold),
            RawStep::Token(Token { kind: TokenKind::Semicolon }) => return Ok(SkipOutcome::Semicolon),
            RawStep::Token(Token { kind: TokenKind::Punct("(") }) => {
                paren_depth += 1;
                if paren_depth > MAX_REDACT_PAREN_DEPTH {
                    return Err(RedactLimit::NestingTooDeep);
                }
                *prev_was_line_start = false;
                pending_nl_ws = "";
            }
            RawStep::Token(Token { kind: TokenKind::Punct(")") }) => {
                paren_depth = paren_depth.saturating_sub(1);
                *prev_was_line_start = false;
                pending_nl_ws = "";
            }
            RawStep::Token(Token { kind: TokenKind::Whitespace(ws) }) => {
                if ws.contains(['\n', '\r']) {
                    *prev_was_line_start = true;
                    pending_nl_ws = ws;
                }
            }
            RawStep::Token(_) => {
                *prev_was_line_start = false;
                pending_nl_ws = "";
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Transitional Step 3 prose / strings / partition-bound / strip helpers
// (Replaced / deleted in Step 4 per policy S9 and P1–P5.)
// ---------------------------------------------------------------------------

pub fn redact_strings_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    if text.len() > MAX_REDACT_INPUT_BYTES || grammar.modes.is_empty() {
        return crate::REDACTED_PLACEHOLDER.to_owned();
    }
    let mut scanner = MultiModeScanner::new(text, grammar);
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut prev_was_dot = false;
    let mut prev_was_pattern_op = false;
    loop {
        match scanner.pop() {
            Ok(RawStep::Eof) => break,
            Ok(RawStep::Withhold) => {
                push_withhold_ellipsis(&mut out);
                break;
            }
            Err(_) => return crate::REDACTED_PLACEHOLDER.to_owned(),
            Ok(RawStep::Token(tok)) => match tok.kind {
                TokenKind::Whitespace(ws) => out.push_str(ws),
                TokenKind::LineComment(_) | TokenKind::BlockComment => {
                    if let Some(t) = tok.kind.trivia_text() {
                        out.push_str(t);
                    }
                }
                TokenKind::StringLiteral { pattern_mask } => {
                    out.push_str(if prev_was_pattern_op { pattern_mask } else { "'?'" });
                    prev_was_dot = false;
                    prev_was_pattern_op = false;
                }
                TokenKind::AmbiguousDoubleQuote => {
                    out.push_str("\"?\"");
                    prev_was_dot = false;
                    prev_was_pattern_op = false;
                }
                TokenKind::Word(raw) => {
                    out.push_str(raw);
                    prev_was_pattern_op = !prev_was_dot && is_pattern_operator(grammar, raw);
                    prev_was_dot = false;
                }
                TokenKind::Punct(raw) => {
                    out.push_str(raw);
                    prev_was_pattern_op = !prev_was_dot && is_pattern_operator(grammar, raw);
                    prev_was_dot = raw == "." || raw == "...";
                }
                TokenKind::QuotedIdentifier(raw) | TokenKind::Marker(raw) => {
                    out.push_str(raw);
                    prev_was_dot = false;
                    prev_was_pattern_op = false;
                }
                TokenKind::MaskedValue => {
                    out.push('?');
                    prev_was_dot = false;
                    prev_was_pattern_op = false;
                }
                TokenKind::Semicolon => {
                    out.push(';');
                    prev_was_dot = false;
                    prev_was_pattern_op = false;
                }
            },
        }
    }
    out
}

fn redact_prose_spans(text: &str, grammar: &GrammarProfile, ansi_quotes: bool, withhold_outer_literal: bool) -> String {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
    let dq = double_quote_for(grammar, ansi_quotes);
    let mut out = String::with_capacity(text.len());
    let mut withheld = false;
    scan_prose(text, grammar, dq, |_start, end, span| match span {
        ProseSpan::Plain(chunk) => {
            out.push_str(chunk);
            Some(end)
        }
        ProseSpan::CodeFence { fence, content_start } => {
            out.push_str(fence);
            match text[content_start..].find(fence) {
                Some(offset) => {
                    let inner = &text[content_start..content_start + offset];
                    let redacted = redact_sql_for_grammar(inner, grammar);
                    out.push_str(&collapse_parameters(redacted));
                    out.push_str(fence);
                    Some(content_start + offset + fence.len())
                }
                None => {
                    out.push('…');
                    None
                }
            }
        }
        ProseSpan::UnicodeQuote => {
            if withhold_outer_literal {
                withheld = true;
                return None;
            }
            out.push('…');
            Some(end)
        }
        ProseSpan::OuterString { quote, is_e_quote, quote_start } => {
            if withhold_outer_literal {
                withheld = true;
                return None;
            }
            let placeholder = if quote == '"' { "\"?\"" } else { "'?'" };
            match scan_outer_quote(text, quote, quote_start, is_e_quote, grammar, dq) {
                Some(literal_end) => {
                    out.push_str(placeholder);
                    Some(literal_end)
                }
                None => {
                    out.push_str(placeholder);
                    None
                }
            }
        }
        ProseSpan::DollarString { closed } => {
            if withhold_outer_literal {
                withheld = true;
                return None;
            }
            out.push_str("'?'");
            closed.then_some(end)
        }
        ProseSpan::Guid => {
            out.push('?');
            Some(end)
        }
    });
    if withheld { "…".into() } else { out }
}

fn scan_outer_quote(
    text: &str,
    quote: char,
    quote_pos: usize,
    is_e_quote: bool,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
) -> Option<usize> {
    let scan_from = if is_e_quote { quote_pos - 1 } else { quote_pos };
    let slice = &text[scan_from..];
    let modes = redact_backslash_modes(grammar);
    let read_end = |backslash: Backslash| -> Option<usize> {
        let mut found = None;
        scan_spanned(
            slice,
            ScanOptions::for_redact_mode(grammar, SqlMode { backslash, double_quote }),
            |_, end, span| match span {
                RawSpan::StringLiteral { quote: q, closed: true, .. } if q == quote => {
                    found = Some(scan_from + end);
                    false
                }
                RawSpan::StringLiteral { closed: false, .. } => false,
                RawSpan::Word(_) if is_e_quote => true,
                _ => false,
            },
        );
        found
    };
    let first = read_end(modes[0]?)?;
    if let Some(alt) = modes[1] {
        let second = read_end(alt)?;
        if first != second {
            return None;
        }
    }
    Some(first)
}

pub(crate) fn redact_backslash_modes(grammar: &GrammarProfile) -> [Option<Backslash>; 2] {
    let default = if grammar.default_string_backslash_escapes { Backslash::Escapes } else { Backslash::Literal };
    let other = match default {
        Backslash::Escapes => Backslash::Literal,
        Backslash::Literal => Backslash::Escapes,
    };
    let models_other = grammar.modes.iter().any(|mode| mode.backslash == other);
    if models_other || grammar.default_string_backslash_escapes {
        [Some(default), Some(other)]
    } else {
        [Some(default), None]
    }
}

fn collapse_parameters(span: String) -> String {
    let items: Vec<&str> = span.split(", ").collect();
    let placeholder = |item: &str| {
        item.split_once(" = ").is_some_and(|(name, value)| {
            name.starts_with(['@', '$', ':']) && matches!(value, "?" | "(?)" | "'?'" | "N'?'" | "E'?'")
        })
    };
    if items.len() > 1 && items.iter().all(|i| placeholder(i)) { format!("{}, …", items[0]) } else { span }
}

/// SQL Server names columns in plans as `[database].[schema].[table].[column]`. Transitional until Step 4 deletes it.
pub fn strip_database(text: &str) -> String {
    strip_parts(text, 3)
}

pub fn strip_parts(text: &str, keep: usize) -> String {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'[' || (i > 0 && (bytes[i - 1] == b'.' || bytes[i - 1] == b']')) {
            let ch = text[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut parts = Vec::new();
        let mut j = i;
        while j < bytes.len() && bytes[j] == b'[' && parts.len() < 4 {
            let (end, _) = skip_quoted_closed_bytes(text, j, b']', false);
            parts.push((j, end));
            if bytes.get(end) == Some(&b'.') && bytes.get(end + 1) == Some(&b'[') {
                j = end + 1;
            } else {
                break;
            }
        }
        let from = if parts.len() > keep { parts[parts.len() - keep].0 } else { i };
        let to = parts.last().map_or(i + 1, |p| p.1);
        out.push_str(&text[from..to]);
        i = to;
    }
    out
}

/// Redact literal values in a partition bound expression. Transitional until Step 4 routes through S9.
pub fn redact_partition_bound_for_grammar(bound: &str, grammar: &GrammarProfile) -> String {
    if bound.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
    if bound.eq_ignore_ascii_case("default") || bound.eq_ignore_ascii_case("maxvalue") {
        return bound.to_string();
    }
    redact_strings_for_grammar(bound, grammar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::{
        DashCommentRule, DollarQuote, HashLineComment, IdentifierQuote, LineCommentEnd, PredicateCase, PreviewLimit,
        SettingTextLiteral,
    };

    fn dual_mode_grammar() -> GrammarProfile {
        GrammarProfile {
            editor_batch_word: None,
            editor_configuration_section: None,
            strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
            modes: &[
                SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
                SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier },
            ],
            default_double_quote: DoubleQuote::Identifier,
            default_string_backslash_escapes: false,
            ansi_quotes_sql_mode: false,
            accept_bracket_identifiers: false,
            accept_backtick_identifiers: false,
            unambiguous_double_quoted_identifiers: true,
            backtick_identifier_backslash_escapes: false,
            double_quoted_identifier_backslash_escapes: false,
            reject_identifier_backslashes_for_catalog_lookup: false,
            lowercase_bare_catalog_identifiers: false,
            catalog_identifier_case_may_be_ambiguous: false,
            statement_word_extra_continue: b"",
            predicate_case: PredicateCase::FoldAll,
            bare_predicate_keywords: &[],
            reserved_identifiers: &[],
            dollar_quote: DollarQuote::Disabled,
            as_dollar_routine_bodies: false,
            unicode_quotes: None,
            parenthesized_parameter_prefixes: b"",
            e_prefixed_string_escapes: true,
            escape_string_continuation_space: b"",
            hash_line_comment: HashLineComment::Disabled,
            slash_line_comments: false,
            line_comment_end: LineCommentEnd::Lf,
            read_dash_comment: DashCommentRule::Always,
            span_dash_comment: DashCommentRule::Always,
            nested_block_comments: false,
            executable_comments: false,
            unclosed_quote_after_separator_is_error: false,
            fingerprint_named_parameters: b"",
            fingerprint_dollar_number_parameters: false,
            fingerprint_fold_unary_sign: true,
            fingerprint_interval_unit_prefix: None,
            insert_format_has_raw_payload: false,
            setting_text_literal: SettingTextLiteral::DoubledQuote,
            preview_limit: PreviewLimit::TrailingLimit,
            limit_offset_comma: false,
            counter_update_last_insert_id: false,
            implicit_statement_boundary: None,
            #[cfg(feature = "native-profile")]
            maintenance: None,
            redact_template_leads: &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "VALUES", "TABLE"],
            redact_ddl_modifiers: &["UNIQUE"],
            redact_parameter_header: false,
            redact_explain_forms: &[&[]],
            redact_explain_paren_options: &[],
            redact_known_non_template_leads: &[&["SET"], &["EXPLAIN"]],
            redact_batch_terminator: None,
            redact_implicit_boundary_words: &[],
            redact_implicit_boundary_exceptions: &[],
            redact_cut_clauses: &[],
            redact_external_relation_functions: &[],
            redact_parameter_markers: &["?", "$N"],
            redact_pattern_operators: &["LIKE", "ILIKE", "~~", "~~*", "!~~", "!~~*"],
            two_part_relation_leads_with_database: false,
            redact_two_part_builtin_qualifiers: &[],
        }
    }

    #[test]
    fn checked_redaction_returns_typed_limits_and_scans_in_linear_time() {
        let grammar = dual_mode_grammar();

        let oversize = "a".repeat(MAX_REDACT_INPUT_BYTES + 1);
        assert_eq!(redact_sql_checked(&oversize, &grammar), Err(RedactLimit::InputTooLarge));

        let at_cap = format!("SELECT {}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH), ")".repeat(MAX_REDACT_PAREN_DEPTH));
        assert!(redact_sql_checked(&at_cap, &grammar).is_ok());

        let over_cap =
            format!("SELECT {}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1), ")".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(redact_sql_checked(&over_cap, &grammar), Err(RedactLimit::NestingTooDeep));
        assert_eq!(redact_sql_for_grammar(&over_cap, &grammar), "…");

        let many = format!("SELECT {}1", "a+".repeat(MAX_REDACT_TOKENS + 1));
        assert_eq!(redact_sql_checked(&many, &grammar), Err(RedactLimit::TooManyTokens));
        assert_eq!(redact_sql_for_grammar(&many, &grammar), "…");

        // 32k commas with a trailing contested backslash literal runs lock-step dual-mode scanning in linear steps.
        let mut wide = String::from("SELECT ");
        for _ in 0..32_000 {
            wide.push_str(", ");
        }
        wide.push_str("'a\\' CANARY'");
        let run = run_statements_checked(&wide, &grammar).unwrap();
        assert!(!run.out.contains("CANARY"));
        assert!(run.out.ends_with('…'));
        assert!(run.max_paren_depth <= MAX_REDACT_PAREN_DEPTH);
        assert!(
            run.scanner_steps <= 4 * wide.len(),
            "dual-mode scanning steps {} exceeded linear budget for {} bytes",
            run.scanner_steps,
            wide.len()
        );
    }
}
