//! SQL statement, expression, and prose redaction built on the single canonical scanner in [`crate::sql::scanner`].
//!
//! Policy v2 (S1–S9, N1–N3, P1–P5): fail closed by construction. Every keep decision depends only on a token's
//! lexical class across all modeled modes in `grammar.modes`, the statement class, and data declared by the grammar
//! and the position of names in the SQL token stream.

mod definition;
mod own_syntax;

use super::qualifiers::{Tok, TokKind, mask_parts, parts_that_name_nothing};
use std::collections::VecDeque;
use std::ops::ControlFlow;

use super::scanner::{RawSpan, ScanOptions, Scanner, has_apparent_inner_block_opener, is_guid};
use crate::dialect::{
    Backslash, DoubleQuote, GrammarProfile, ImplicitBoundaryException, LineCommentKind, ReadSyntax, SqlMode,
};

/// Maximum byte length accepted by statement, expression, and prose redaction before failing closed.
pub const MAX_REDACT_INPUT_BYTES: usize = crate::plan::MAX_PLAN_BYTES;

/// Maximum parenthesis nesting depth tracked during SQL redaction before failing closed.
pub const MAX_REDACT_PAREN_DEPTH: usize = 256;

/// Maximum token count scanned during SQL, expression, or prose redaction before failing closed.
pub const MAX_REDACT_TOKENS: usize = 65_536;

/// How many bytes are read again of a statement that is too long for the whole of it. They say what it does and to what.
pub const MAX_REDACT_BEGINNING_BYTES: usize = 16 * 1024;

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

/// A statement without its values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedStatement {
    pub text: String,
    /// The text is only the beginning of a statement that is too long. An ellipsis doesn't say that, because it also stands
    /// for a value.
    pub is_cut: bool,
}

/// As [`redact_scanned_sql`], but a statement that exceeds a resource limit keeps its beginning.
pub fn redact_long_sql(text: &str, grammar: &GrammarProfile, is_name: &dyn Fn(&str) -> bool) -> RedactedStatement {
    if let Ok(run) = run_statements(text, grammar, is_name, false) {
        return RedactedStatement { text: run.out, is_cut: false };
    }
    let beginning = complete_beginning(&text[..text.floor_char_boundary(MAX_REDACT_BEGINNING_BYTES)]);
    let beginning = run_statements(beginning, grammar, is_name, false);
    RedactedStatement { text: beginning.map_or_else(|_| "…".to_owned(), |run| run.out), is_cut: true }
}

/// Redact a statement of which its source has kept only the beginning. The source can have cut it at any byte, also within
/// a value.
pub fn redact_sql_beginning(text: &str, grammar: &GrammarProfile) -> String {
    redact_long_sql(complete_beginning(text), grammar, &|_| false).text
}

/// The beginning of a longer text up to its last space or comma. A name, number or key that the cut is in would look like a
/// shorter one. The space or comma can be in a string, a quoted name or a comment. That is then open at the end, and
/// [`span_is_closed_and_safe`] withholds it. A dot without its second name would withhold the whole statement.
fn complete_beginning(beginning: &str) -> &str {
    let end = beginning.rfind(|c: char| c == ',' || c.is_ascii_whitespace()).map_or(0, |last| last + 1);
    let complete = &beginning[..end];
    match complete.trim_end() {
        dotted if dotted.ends_with('.') => dotted.trim_end_matches(|c: char| c == '.' || c.is_whitespace()),
        _ => complete,
    }
}

/// Redact SQL statements under the grammar (S1–S8, N1–N3), failing closed to `"…"` on any resource limit. A plain text
/// can't say that it is only the beginning of a statement. [`redact_long_sql`] can.
pub fn redact_sql_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_sql_checked(text, grammar).unwrap_or_else(|_| "…".to_owned())
}

/// As [`redact_sql_for_grammar`], for a statement of a scan. A double-quoted word that can be a name or a text stays when
/// the scan lists it as a name.
pub fn redact_scanned_sql(text: &str, grammar: &GrammarProfile, is_name: &dyn Fn(&str) -> bool) -> String {
    run_statements(text, grammar, is_name, false).map_or_else(|_| "…".to_owned(), |run| run.out)
}

/// Redact SQL statements under the grammar, returning a typed limit error when a resource cap is exceeded.
pub fn redact_sql_checked(text: &str, grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    Ok(run_statements(text, grammar, &|_| false, false)?.out)
}

/// Redact a SQL expression (plan predicate, index/partition expression, filter, default, check constraint)
/// under the grammar, failing closed to `"…"` when a resource limit is exceeded (S9).
pub fn redact_expression_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_expression_checked(text, grammar).unwrap_or_else(|_| "…".to_owned())
}

/// Redact one key of an index, which is a name or an expression. A name can hold a number, and keeps it. So does the
/// name of a column of which MySQL indexes only the first characters, as in `note(8)`. Every engine's read puts an
/// expression into brackets, unless it's the call of a function.
pub fn redact_key_for_grammar(key: &str, grammar: &GrammarProfile) -> String {
    let prefix = |(name, rest): (&str, &str)| {
        let length = rest.strip_suffix(" DESC").unwrap_or(rest).strip_suffix(')');
        !name.is_empty()
            && length.is_some_and(|length| !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit()))
    };
    let name = !key.contains(['(', '\'']) || !key.contains('\'') && key.split_once('(').is_some_and(prefix);
    if name { key.to_owned() } else { redact_expression_for_grammar(key, grammar) }
}

/// Redact a SQL expression under the grammar, returning a typed limit error when a resource cap is exceeded (S9).
pub fn redact_expression_checked(text: &str, grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    redact_expression_checked_inner(text, grammar)
}

/// Redact prose under the grammar according to its declared source; there is no default source.
/// `ProseSource::Engine` always returns the withheld placeholder whole.
pub fn redact_prose_for_grammar(text: &str, grammar: &GrammarProfile, source: ProseSource) -> String {
    redact_prose_checked(text, grammar, source).unwrap_or_else(|_| "…".to_owned())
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
    StringLiteral { pattern_mask: &'static str, raw: &'a str },
    AmbiguousDoubleQuote(&'a str),
    QuotedIdentifier(&'a str),
    Marker(&'a str),
    MaskedValue(&'a str),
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

/// How far the scanner is into a type with a length, such as `nvarchar(200)` or `decimal(18, 2)`. The length is part of
/// the schema, not a value.
#[derive(Clone, Copy, Default)]
enum SizedType {
    #[default]
    Outside,
    /// After a quoted name or AS, where only a type can follow.
    Named,
    Name,
    Open,
    Length,
}

impl SizedType {
    fn after(self, span: RawSpan<'_>) -> Self {
        match (self, span) {
            (at, RawSpan::Whitespace(_) | RawSpan::LineComment { .. } | RawSpan::BlockComment { .. }) => at,
            (_, RawSpan::Word(name)) if is_sized_type(name) => Self::Name,
            (_, RawSpan::QuotedIdentifier { raw, .. }) if is_sized_type(raw.trim_matches(['[', ']'])) => Self::Name,
            (Self::Named, RawSpan::Word(name)) if is_sized_type_after_a_name(name) => Self::Name,
            (_, RawSpan::QuotedIdentifier { .. }) => Self::Named,
            (_, RawSpan::Word(word)) if word.eq_ignore_ascii_case("AS") => Self::Named,
            (Self::Name, RawSpan::Punct("(")) | (Self::Length, RawSpan::Punct(",")) => Self::Open,
            // MySQL has the longest: 65,535. A larger number isn't a length.
            (Self::Open, RawSpan::Number(length)) if length.parse::<u16>().is_ok() => Self::Length,
            _ => Self::Outside,
        }
    }
}

/// Types that share their name with a function in some engine, where the number in brackets is a value.
fn is_sized_type_after_a_name(name: &str) -> bool {
    ["binary", "bit", "char", "datetime", "float", "int", "nchar", "time", "timestamp"]
        .iter()
        .any(|sized| name.eq_ignore_ascii_case(sized))
}

fn is_sized_type(name: &str) -> bool {
    [
        "character",
        "varchar",
        "nvarchar",
        "varbinary",
        "varying",
        "decimal",
        "numeric",
        "datetime2",
        "datetimeoffset",
        "fixedstring",
        "datetime64",
    ]
    .iter()
    .any(|sized| name.eq_ignore_ascii_case(sized))
}

struct MultiModeScanner<'a, 'grammar> {
    grammar: &'grammar GrammarProfile,
    scanners: Vec<Scanner<'a, 'grammar>>,
    sized_type: SizedType,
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
        let mut modes: Vec<SqlMode> = grammar.modes.to_vec();
        for &mode in grammar.modes {
            if mode.backslash == Backslash::Escapes {
                let literal_twin = SqlMode { backslash: Backslash::Literal, double_quote: mode.double_quote };
                if !modes.contains(&literal_twin) {
                    modes.push(literal_twin);
                }
            }
        }
        let scanners =
            modes.into_iter().map(|mode| Scanner::new(text, ScanOptions::for_redact_mode(grammar, mode))).collect();
        Self {
            grammar,
            scanners,
            sized_type: SizedType::default(),
            peek_buf: VecDeque::new(),
            terminal: None,
            tokens_seen: 0,
        }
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

        self.sized_type = self.sized_type.after(first_span);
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
                    RawSpan::StringLiteral { raw, quote, body, .. } => {
                        TokenKind::StringLiteral { pattern_mask: string_literal_mask(quote, body), raw }
                    }
                    _ => unreachable!(),
                },
                (true, true) => {
                    let raw = match first_span {
                        RawSpan::QuotedIdentifier { raw, .. } | RawSpan::StringLiteral { raw, .. } => raw,
                        _ => unreachable!(),
                    };
                    if raw.starts_with('"') {
                        TokenKind::AmbiguousDoubleQuote(raw)
                    } else {
                        TokenKind::StringLiteral { pattern_mask: "'?'", raw }
                    }
                }
                (false, false) => unreachable!(),
            }
        } else {
            match first_span {
                RawSpan::Whitespace(ws) => TokenKind::Whitespace(ws),
                RawSpan::LineComment { kind, .. } => TokenKind::LineComment(kind),
                RawSpan::BlockComment { .. } => TokenKind::BlockComment,
                RawSpan::DollarString { raw, .. } => TokenKind::StringLiteral { pattern_mask: "'?'", raw },
                RawSpan::Marker(m) => TokenKind::Marker(m),
                RawSpan::Number(length) if matches!(self.sized_type, SizedType::Length) => TokenKind::Marker(length),
                RawSpan::Number(raw) | RawSpan::Guid(raw) => TokenKind::MaskedValue(raw),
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

/// A closer sitting on an odd run of backslashes is an escaped quote under the other reading, so the
/// following bytes are not a new token. Withhold from that span (`'it\'s', 'secret'` must not emit `secret`).
fn ends_with_odd_backslash(body: &str) -> bool {
    let mut run = 0usize;
    for byte in body.bytes().rev() {
        if byte != b'\\' {
            break;
        }
        run += 1;
    }
    run % 2 == 1
}

fn span_is_closed_and_safe(span: RawSpan<'_>, grammar: &GrammarProfile) -> bool {
    match span {
        RawSpan::BlockComment { raw, closed, .. } => {
            closed && (grammar.nested_block_comments || !has_apparent_inner_block_opener(raw))
        }
        RawSpan::StringLiteral { closed, body, .. } => closed && !ends_with_odd_backslash(body),
        RawSpan::QuotedIdentifier { closed, .. } | RawSpan::DollarString { closed, .. } => closed,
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
    word.len() >= 16 && word.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Per-statement emitter & N1 / N2 / N3 name qualification rules
// ---------------------------------------------------------------------------

/// The kind of object that a DDL statement is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Defines {
    Table,
    View,
    Other,
}

#[derive(Clone, Copy)]
enum StmtItem<'a> {
    Trivia(&'a str),
    Raw(&'a str),
    Dot(&'a str),
    Ellipsis,
    Word(&'a str),
    QuotedIdent(&'a str),
    /// A name or a text, as the engine decides when it runs the statement.
    AmbiguousDq(&'a str),
}

impl<'a> StmtItem<'a> {
    fn text(self) -> &'a str {
        match self {
            Self::Trivia(s) | Self::Raw(s) | Self::Dot(s) | Self::Word(s) | Self::QuotedIdent(s) => s,
            Self::Ellipsis => "…",
            Self::AmbiguousDq(_) => "\"?\"",
        }
    }
}

fn is_word(item: Option<StmtItem<'_>>, words: &[&str]) -> bool {
    matches!(item, Some(StmtItem::Word(word)) if words.iter().any(|one| word.eq_ignore_ascii_case(one)))
}

/// Where a double-quoted word can only be a name: beside a dot, after a word such as JOIN, after the FROM or AS of a
/// SELECT, and in the column list of an INSERT.
#[derive(Default)]
struct NamePlace<'a> {
    previous: Option<StmtItem<'a>>,
    before_previous: Option<StmtItem<'a>>,
    /// For each open parenthesis and the statement itself: whether it holds a SELECT or DELETE.
    selects: Vec<bool>,
    outer_selects: bool,
    /// The target of an INTO, up to its column list, and the depth of that list.
    into_target: bool,
    column_list: Option<usize>,
}

impl<'a> NamePlace<'a> {
    fn holds_a_name(&self, rest: &[StmtItem<'a>]) -> bool {
        let next = rest.iter().find(|item| !matches!(item, StmtItem::Trivia(_)));
        if matches!(next, Some(StmtItem::Dot(_))) {
            return true;
        }
        let selects = self.selects.last().copied().unwrap_or(self.outer_selects);
        match self.previous {
            Some(StmtItem::Dot(_)) => true,
            Some(StmtItem::Raw("(" | ",")) => self.column_list == Some(self.selects.len()),
            // `x IS DISTINCT FROM "value"`, `TRIM('a' FROM "value")` and `IDENTIFIED WITH x AS "hash"` hold a text.
            word if is_word(word, &["FROM"]) => selects && !is_word(self.before_previous, &["DISTINCT"]),
            word if is_word(word, &["AS"]) => selects,
            word => is_word(word, &["JOIN", "INTO", "UPDATE", "TABLE"]),
        }
    }

    fn pass(&mut self, item: StmtItem<'a>) {
        match item {
            StmtItem::Trivia(_) => return,
            StmtItem::Raw("(") => {
                self.selects.push(false);
                if std::mem::take(&mut self.into_target) {
                    self.column_list = Some(self.selects.len());
                }
            }
            StmtItem::Raw(")") => {
                self.column_list.take_if(|depth| *depth == self.selects.len());
                self.selects.pop();
            }
            StmtItem::Word(word) => {
                let after_a_name = match self.previous {
                    Some(StmtItem::Word(before)) => !before.eq_ignore_ascii_case("INTO"),
                    previous => matches!(previous, Some(StmtItem::QuotedIdent(_) | StmtItem::AmbiguousDq(_))),
                };
                self.into_target = word.eq_ignore_ascii_case("INTO") || self.into_target && !after_a_name;
                if word.eq_ignore_ascii_case("SELECT") || word.eq_ignore_ascii_case("DELETE") {
                    *self.selects.last_mut().unwrap_or(&mut self.outer_selects) = true;
                    // `INSERT INTO t (SELECT a, "value" FROM s)` has no column list.
                    self.column_list = None;
                }
            }
            StmtItem::Dot(_) | StmtItem::QuotedIdent(_) | StmtItem::AmbiguousDq(_) => {}
            StmtItem::Raw(_) | StmtItem::Ellipsis => self.into_target = false,
        }
        self.before_previous = self.previous.replace(item);
    }
}

/// A server that normalizes statements writes `IN (...)` for a list of values, and `LIMIT ?, ...` for one without brackets
/// of its own. Nothing else is between these brackets or behind the first value, so there is nothing to hide. Dots anywhere
/// else have to join two names.
fn leaves_out_a_list(text: &str, before: &[Tok<'_>], after: &[StmtItem<'_>]) -> bool {
    let is = |token: &Tok<'_>, sign: &str| &text[token.start..token.end] == sign;
    match before {
        [.., value, comma] if is(value, "?") && is(comma, ",") => {
            matches!(after.first(), None | Some(StmtItem::Trivia(_) | StmtItem::Raw(")" | "," | ";")))
        }
        [.., bracket] if is(bracket, "(") => {
            let next = after.iter().find(|item| !matches!(item, StmtItem::Trivia(_)));
            matches!(next, Some(StmtItem::Raw(")")))
        }
        _ => false,
    }
}

/// Join the tokens that the multimode scanner admitted, and mask the parts of names that can hold a value.
fn render_items(items: &[StmtItem<'_>], grammar: &GrammarProfile, is_name: &dyn Fn(&str) -> bool) -> Option<String> {
    let mut text = String::new();
    let mut tokens = Vec::with_capacity(items.len());
    let mut place = NamePlace::default();
    for (at, &item) in items.iter().enumerate() {
        let item = match item {
            StmtItem::AmbiguousDq(raw)
                if grammar.is_valid_quoted_identifier_token(raw)
                    && (place.holds_a_name(&items[at + 1..]) || is_name(&unquote_identifier(raw, grammar))) =>
            {
                StmtItem::QuotedIdent(raw)
            }
            item => item,
        };
        place.pass(item);
        let start = text.len();
        text.push_str(item.text());
        let end = text.len();
        let kind = match item {
            StmtItem::Trivia(_) => continue,
            StmtItem::Word(w) if !crate::dialect::is_valid_quoted_identifier_content(w) => TokKind::InvalidQuotedIdent,
            StmtItem::Word(w) => TokKind::Word(w),
            StmtItem::QuotedIdent(raw) if !grammar.is_valid_quoted_identifier_token(raw) => TokKind::InvalidQuotedIdent,
            StmtItem::QuotedIdent(_) | StmtItem::AmbiguousDq(_) | StmtItem::Raw("?") => TokKind::ChainPart,
            StmtItem::Ellipsis => TokKind::EllipsisPart,
            StmtItem::Dot("...") if leaves_out_a_list(&text, &tokens, &items[at + 1..]) => TokKind::EllipsisPart,
            StmtItem::Dot(dots) => {
                for offset in 0..dots.len() {
                    tokens.push(Tok { start: start + offset, end: start + offset + 1, kind: TokKind::Dot });
                }
                continue;
            }
            StmtItem::Raw(text) => TokKind::punctuation(text),
        };
        tokens.push(Tok { start, end, kind });
    }
    let masked = parts_that_name_nothing(&tokens)?;
    if masked.is_empty() { Some(text) } else { mask_parts(&text, &masked) }
}

fn flush_statement(items: &[StmtItem<'_>], grammar: &GrammarProfile, is_name: &dyn Fn(&str) -> bool, out: &mut String) {
    out.push_str(render_items(items, grammar, is_name).as_deref().unwrap_or("…"));
}

fn unquote_identifier(raw: &str, grammar: &GrammarProfile) -> String {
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
    alter_table_awaits_action: bool,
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

    fn from_ddl(verb_upper: &str, kind: Defines) -> Self {
        let mut s = Self::default();
        s.is_alter_table = verb_upper == "ALTER" && kind == Defines::Table;
        s.alter_table_awaits_action = s.is_alter_table;
        s.drop_awaits_if = verb_upper == "DROP";
        s.create_view_awaits_as_select = verb_upper == "CREATE" && kind == Defines::View;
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

/// `opened` says that the text is itself the literal of a call, whose own literals then stay hidden.
fn run_statements(
    text: &str,
    grammar: &GrammarProfile,
    is_name: &dyn Fn(&str) -> bool,
    opened: bool,
) -> Result<StatementRun, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    if grammar.modes.is_empty() {
        return Ok(StatementRun {
            out: "…".to_owned(),
            #[cfg(test)]
            max_paren_depth: 0,
            #[cfg(test)]
            scanner_steps: 0,
        });
    }

    let mut scanner = MultiModeScanner::new(text, grammar);
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut prev_was_line_start = true;
    let mut batch_start = true;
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
                batch_start = false;
                continue;
            }
            LeadingOutcome::Ready => {}
        }

        // Check for standalone batch terminator line (for grammars with a batch terminator) between statements.
        if is_batch_terminator_at(&mut scanner, grammar, 0, prev_was_line_start)? {
            let RawStep::Token(tok) = scanner.pop()? else { unreachable!() };
            if let TokenKind::Word(w) = tok.kind {
                out.push_str(w);
            }
            prev_was_line_start = false;
            batch_start = true;
            continue;
        }

        // 2. Classify and run one statement.
        let mut items: Vec<StmtItem<'_>> = Vec::new();
        let first_in_batch = std::mem::take(&mut batch_start);
        let class = match own_syntax::read(&mut scanner, grammar, prev_was_line_start, first_in_batch)? {
            Some(call) => StmtClass::Call(call),
            None => classify_statement(&mut scanner, grammar, &mut items, &mut prev_was_line_start)?,
        };
        let outcome = match class {
            StmtClass::Withhold => {
                if !matches!(items.last(), Some(StmtItem::Ellipsis)) {
                    items.push(StmtItem::Ellipsis);
                }
                flush_statement(&items, grammar, is_name, &mut out);
                break;
            }
            StmtClass::Cut { prefix, mode } => {
                let lead = prefix.as_deref().unwrap_or_default();
                let marker = if lead.is_empty() { "…" } else { " …" };
                let mut shown = lead.split_whitespace().count();
                out.push_str(lead);
                if let Some(name) = listed_name_after(&mut scanner, lead, grammar, is_name)? {
                    out.push(' ');
                    out.push_str(name);
                    shown += 1;
                }
                if matches!(mode, CutMode::ToEof) {
                    // Raw non-SQL payload (e.g. COPY ... FROM STDIN) withholds to EOF.
                    out.push_str(marker);
                    break;
                }
                // The words that were shown are among the skipped ones. `COMMIT` alone hides nothing.
                let hides = |skipped| lead.is_empty() || skipped > shown;
                match leave_out_rest(&mut scanner, grammar, &mut prev_was_line_start, &mut out, marker, hides)? {
                    ControlFlow::Break(()) => break,
                    ControlFlow::Continue(new_batch) => batch_start = new_batch,
                }
                continue;
            }
            StmtClass::Definition => {
                flush_statement(&items, grammar, is_name, &mut out);
                let hides = |skipped| skipped > 0;
                match leave_out_rest(&mut scanner, grammar, &mut prev_was_line_start, &mut out, " …", hides)? {
                    ControlFlow::Break(()) => break,
                    ControlFlow::Continue(new_batch) => batch_start = new_batch,
                }
                continue;
            }
            StmtClass::Call(call) => {
                let writer = own_syntax::Writer { grammar, is_name, opened, out: &mut out };
                writer.write(call, &mut scanner, &mut items, &mut prev_was_line_start)?
            }
            StmtClass::Template(mut state) => {
                let outcome =
                    run_template_statement(&mut scanner, grammar, &mut state, &mut items, &mut prev_was_line_start)?;
                #[cfg(test)]
                {
                    max_paren_depth = max_paren_depth.max(state.max_paren_depth);
                }
                outcome
            }
        };
        match outcome {
            TemplateOutcome::Eof => {
                flush_statement(&items, grammar, is_name, &mut out);
                break;
            }
            TemplateOutcome::Withhold => {
                if !matches!(items.last(), Some(StmtItem::Ellipsis)) {
                    items.push(StmtItem::Ellipsis);
                }
                flush_statement(&items, grammar, is_name, &mut out);
                break;
            }
            TemplateOutcome::Semicolon => {
                flush_statement(&items, grammar, is_name, &mut out);
                out.push(';');
                prev_was_line_start = false;
            }
            TemplateOutcome::BatchTerminator(word) => {
                flush_statement(&items, grammar, is_name, &mut out);
                out.push_str(word);
                prev_was_line_start = false;
                batch_start = true;
            }
            TemplateOutcome::ImplicitBoundary => {
                flush_statement(&items, grammar, is_name, &mut out);
                // Next loop iteration classifies the new statement starting at the peeked boundary word.
            }
            TemplateOutcome::CutClause(mode) => {
                if !matches!(items.last(), Some(StmtItem::Ellipsis)) {
                    items.push(StmtItem::Ellipsis);
                }
                flush_statement(&items, grammar, is_name, &mut out);
                match mode {
                    CutMode::ToEof => break,
                    CutMode::ToTerminator => {
                        // The mark is among the items.
                        let line_start = &mut prev_was_line_start;
                        match leave_out_rest(&mut scanner, grammar, line_start, &mut out, "", |_| false)? {
                            ControlFlow::Break(()) => break,
                            ControlFlow::Continue(new_batch) => batch_start = new_batch,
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

/// Whether the token `at` this place, which begins a line or doesn't, ends a batch.
fn is_batch_terminator_at(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    at: usize,
    prev_was_line_start: bool,
) -> Result<bool, RedactLimit> {
    let Some(batch_word) = grammar.redact_batch_terminator else {
        return Ok(false);
    };
    if !prev_was_line_start {
        return Ok(false);
    }
    let RawStep::Token(tok) = scanner.peek(at)? else {
        return Ok(false);
    };
    let TokenKind::Word(w) = tok.kind else {
        return Ok(false);
    };
    if !w.eq_ignore_ascii_case(batch_word) {
        return Ok(false);
    }
    // Followed by EOF, newline whitespace, or horizontal whitespace then newline/comment/EOF.
    match scanner.peek(at + 1)? {
        RawStep::Eof => Ok(true),
        RawStep::Token(Token { kind: TokenKind::Whitespace(ws) }) => {
            if ws.contains(['\n', '\r']) {
                return Ok(true);
            }
            Ok(matches!(
                scanner.peek(at + 2)?,
                RawStep::Eof | RawStep::Token(Token { kind: TokenKind::LineComment(_) })
            ))
        }
        RawStep::Token(Token { kind: TokenKind::LineComment(_) }) => Ok(true),
        _ => Ok(false),
    }
}

enum StmtClass {
    Template(ActiveStmtState),
    Call(ReadSyntax),
    /// Its kind and its name are taken. The body follows.
    Definition,
    Cut {
        prefix: Option<String>,
        mode: CutMode,
    },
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

    // Optional parameter declaration header (`(@P1 int, @P2 nvarchar(4000))SELECT ...`) for grammars that declare it.
    if grammar.own_syntax.is_some()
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
    let body_class = match own_syntax::read(scanner, grammar, *prev_was_line_start, false)? {
        Some(call) => StmtClass::Call(call),
        None => classify_statement_core(scanner, grammar, &mut body_items, prev_was_line_start, 0)?,
    };
    if !matches!(body_class, StmtClass::Cut { .. } | StmtClass::Withhold) {
        items.extend(header_items);
        items.extend(body_items);
    }
    Ok(body_class)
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
    forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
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
            RawStep::Token(Token { kind: TokenKind::Marker("?") }) if !expecting_name && !saw_value => {
                saw_value = true;
                idx += 1;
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
    // Zero or more modifiers, strictly from `grammar.redact_ddl_modifiers`.
    let modifiers = definition::modifiers(scanner, grammar)?;
    if let Some((kind, end)) = template_kind_at(scanner, modifiers.end)? {
        modifiers.write(scanner, end, items, prev_was_line_start)?;
        return Ok(StmtClass::Template(ActiveStmtState::from_ddl(&verb_upper, kind)));
    }
    if let Some((kind, end)) = definition::kind_at(scanner, grammar, modifiers.end)? {
        modifiers.write(scanner, end, items, prev_was_line_start)?;
        if verb_upper == "DROP" {
            return Ok(StmtClass::Template(ActiveStmtState::from_ddl(&verb_upper, Defines::Other)));
        }
        definition::write_name(scanner, kind, items, prev_was_line_start)?;
        return Ok(StmtClass::Definition);
    }

    // Non-template DDL (e.g. CREATE FOREIGN TABLE, CREATE LOGIN, ALTER SYSTEM): cut class.
    if let Some((canonical, is_copy)) = match_known_non_template_lead(scanner, grammar)? {
        let mode = if is_copy { CutMode::ToEof } else { CutMode::ToTerminator };
        return Ok(StmtClass::Cut { prefix: Some(canonical), mode });
    }
    Ok(StmtClass::Cut { prefix: None, mode: CutMode::ToTerminator })
}

/// The kind of an object whose whole definition is shown without its values, and where the word for it ends.
fn template_kind_at(
    scanner: &mut MultiModeScanner<'_, '_>,
    at: usize,
) -> Result<Option<(Defines, usize)>, RedactLimit> {
    for (words, kind) in [
        (&["MATERIALIZED", "VIEW"][..], Defines::View),
        (&["TABLE"][..], Defines::Table),
        (&["INDEX"][..], Defines::Other),
        (&["VIEW"][..], Defines::View),
        (&["SEQUENCE"][..], Defines::Other),
    ] {
        if let Some(end) = match_token_sequence(scanner, at, words)? {
            return Ok(Some((kind, end)));
        }
    }
    Ok(None)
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

/// Leaves out the rest of a statement and writes `marker` when that hides something. `hides` gets the number of tokens
/// that were left out. Breaks at the end of the text, and otherwise says whether a new batch starts.
fn leave_out_rest(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    line_start: &mut bool,
    out: &mut String,
    marker: &str,
    hides: impl FnOnce(usize) -> bool,
) -> Result<ControlFlow<(), bool>, RedactLimit> {
    let (outcome, skipped) = skip_until_terminator(scanner, grammar, line_start)?;
    if hides(skipped) || matches!(outcome, SkipOutcome::Withhold) {
        out.push_str(marker);
    }
    let new_batch = match outcome {
        SkipOutcome::Eof | SkipOutcome::Withhold => return Ok(ControlFlow::Break(())),
        SkipOutcome::Semicolon => {
            out.push(';');
            false
        }
        SkipOutcome::BatchTerminator(ws_before, word) => {
            out.push_str(ws_before);
            out.push_str(word);
            true
        }
    };
    *line_start = false;
    Ok(ControlFlow::Continue(new_batch))
}

/// The name that follows the first words of a statement whose rest is hidden, as in `USE shop`. It stays when the scan
/// lists it.
fn listed_name_after<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    lead: &str,
    grammar: &GrammarProfile,
    is_name: &dyn Fn(&str) -> bool,
) -> Result<Option<&'a str>, RedactLimit> {
    let words: Vec<_> = lead.split_whitespace().collect();
    let Some(after) = match_token_sequence(scanner, 0, &words)?.filter(|after| *after > 0) else { return Ok(None) };
    let PeekNonTrivia::Token { tok, .. } = scanner.peek_non_trivia_from(after, 0)? else { return Ok(None) };
    Ok(match tok.kind {
        TokenKind::Word(name) if is_name(name) => Some(name),
        TokenKind::QuotedIdentifier(raw) if is_name(&unquote_identifier(raw, grammar)) => Some(raw),
        _ => None,
    })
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
        if is_batch_terminator_at(scanner, grammar, 0, *prev_was_line_start)? {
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
            let mode = if state.is_insert && grammar.insert_format_has_raw_payload {
                CutMode::ToEof
            } else {
                CutMode::ToTerminator
            };
            return Ok(TemplateOutcome::CutClause(mode));
        }

        // A clause that only this engine has, such as the hints at the end of a statement, never after `.`.
        if state.paren_depth == 0
            && !state.prev_was_dot
            && let TokenKind::Word(_) = tok.kind
            && let Some(clause) = own_syntax::read_clause(scanner, grammar, *prev_was_line_start)?
        {
            if let Some(cut) = own_syntax::take_clause(clause, scanner, items, prev_was_line_start)? {
                return Ok(cut);
            }
            state.prev_allows_null = false;
            state.prev_was_pattern_op = false;
            state.prev_word = None;
            continue;
        }

        // S7: Cut clauses (depth 0 by default, or any paren depth when declared), never after `.`.
        if !state.prev_was_dot
            && let TokenKind::Word(_) = tok.kind
            && let Some(cut_mode) = match_cut_clause(scanner, grammar, state)?
        {
            return Ok(TemplateOutcome::CutClause(cut_mode));
        }

        // A grammar that does not declare SETTINGS still withholds `SETTINGS name = value`.
        // `FROM settings` is not an assignment, so the relation name stays.
        if state.paren_depth == 0
            && !state.prev_was_dot
            && let TokenKind::Word(w) = tok.kind
            && unknown_settings_assignment(scanner, w)?
        {
            let mode = if state.is_insert && grammar.insert_format_has_raw_payload {
                CutMode::ToEof
            } else {
                CutMode::ToTerminator
            };
            return Ok(TemplateOutcome::CutClause(mode));
        }

        // S6: Implicit statement boundaries at paren depth 0, never after `.` (grammars with implicit boundaries).
        if state.paren_depth == 0
            && !state.prev_was_dot
            && !grammar.redact_implicit_boundary_words.is_empty()
            && let TokenKind::Word(w) = tok.kind
        {
            // GOTO-style statement label (`my_secret_label:` or `my_secret_label :`): bare word followed by single `:` at depth 0.
            if matches!(
                scanner.peek_non_trivia_from(1, 0)?,
                PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct(":") }, .. }
            ) {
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
                    if state.cte_awaits_main {
                        if w.eq_ignore_ascii_case("INSERT") {
                            state.is_insert = true;
                            state.cte_awaits_main = false;
                        } else if w.eq_ignore_ascii_case("SELECT")
                            || w.eq_ignore_ascii_case("UPDATE")
                            || w.eq_ignore_ascii_case("DELETE")
                            || w.eq_ignore_ascii_case("MERGE")
                            || w.eq_ignore_ascii_case("REPLACE")
                        {
                            state.cte_awaits_main = false;
                        }
                    }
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

fn push_value_token<'a>(kind: TokenKind<'a>, allow_null: bool, allow_wildcard: bool, items: &mut Vec<StmtItem<'a>>) {
    match kind {
        TokenKind::Whitespace(_) | TokenKind::LineComment(_) | TokenKind::BlockComment => {
            if let Some(t) = kind.trivia_text() {
                items.push(StmtItem::Trivia(t));
            }
        }
        TokenKind::StringLiteral { pattern_mask, .. } => {
            items.push(StmtItem::Raw(if allow_wildcard { pattern_mask } else { "'?'" }));
        }
        TokenKind::AmbiguousDoubleQuote(raw) => items.push(StmtItem::AmbiguousDq(raw)),
        TokenKind::QuotedIdentifier(raw) => items.push(StmtItem::QuotedIdent(raw)),
        TokenKind::Marker(raw) => items.push(StmtItem::Raw(raw)),
        TokenKind::MaskedValue(_) => items.push(StmtItem::Raw("?")),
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
            let unquoted = unquote_identifier(raw, grammar);
            matches_external_relation_function(grammar, &unquoted)
        }
        _ => false,
    }
}

fn matches_external_relation_function(grammar: &GrammarProfile, word: &str) -> bool {
    let bytes = word.as_bytes();
    grammar.redact_external_relation_functions.iter().any(|entry| {
        if let Some(prefix) = entry.strip_suffix('*') {
            bytes.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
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
    for clause in grammar.redact_cut_clauses {
        if state.paren_depth > 0 && !clause.any_paren_depth {
            continue;
        }
        let Some(after_idx) = match_token_sequence(scanner, 0, clause.words)? else {
            continue;
        };
        let next_is_open_paren = matches!(
            scanner.peek_non_trivia_from(after_idx, 0)?,
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
        );
        if clause.requires_open_paren != next_is_open_paren {
            continue;
        }
        // `FROM settings` is a relation. The clause is only `SETTINGS name = value`.
        if clause.words.len() == 1
            && clause.words[0].eq_ignore_ascii_case("SETTINGS")
            && !settings_assignment_at(scanner, after_idx)?
        {
            continue;
        }
        // Any cut clause inside an INSERT on a grammar whose INSERT FORMAT introduces raw non-SQL payloads
        // must withhold to EOF so semicolons inside a subsequent FORMAT payload cannot break out of the cut.
        let is_raw_payload = (state.is_insert && grammar.insert_format_has_raw_payload)
            || (clause.words.len() == 2
                && clause.words[0].eq_ignore_ascii_case("FROM")
                && clause.words[1].eq_ignore_ascii_case("STDIN"));
        return Ok(Some(if is_raw_payload { CutMode::ToEof } else { CutMode::ToTerminator }));
    }
    Ok(None)
}

/// Evaluate S6 implicit statement boundary + its grammar-declared structured clause-level exceptions at paren depth 0.
fn starts_implicit_statement(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    state: &mut ActiveStmtState,
    word: &str,
) -> Result<bool, RedactLimit> {
    if !grammar.redact_implicit_boundary_words.iter().any(|kw| kw.eq_ignore_ascii_case(word)) {
        return Ok(false);
    }
    let prev = state.prev_word.unwrap_or("");
    let next_non_trivia = scanner.peek_non_trivia_from(1, 0)?;

    let mut exempt = false;
    for &rule in grammar.redact_implicit_boundary_exceptions {
        let matched = match rule {
            ImplicitBoundaryException::SetAfterUpdate => {
                if word.eq_ignore_ascii_case("SET") && state.update_awaits_set {
                    state.update_awaits_set = false;
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::AlterTableActionBefore { word: kw, next } => {
                if state.is_alter_table
                    && state.alter_table_awaits_action
                    && word.eq_ignore_ascii_case(kw)
                    && matches!(
                        next_non_trivia,
                        PeekNonTrivia::Token { tok: Token { kind: TokenKind::Word(nw) }, .. }
                            if next.iter().any(|allowed| allowed.eq_ignore_ascii_case(nw))
                    )
                {
                    state.alter_table_awaits_action = false;
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::AlterTableActionUnlessNext { word: kw, forbidden_next } => {
                if state.is_alter_table
                    && state.alter_table_awaits_action
                    && word.eq_ignore_ascii_case(kw)
                    && !matches!(
                        next_non_trivia,
                        PeekNonTrivia::Token { tok: Token { kind: TokenKind::Word(nw) }, .. }
                            if forbidden_next.iter().any(|denied| denied.eq_ignore_ascii_case(nw))
                    )
                {
                    state.alter_table_awaits_action = false;
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::DropIf => state.drop_awaits_if && word.eq_ignore_ascii_case("IF"),
            ImplicitBoundaryException::CaseClause(kw) => state.case_depth_0 > 0 && word.eq_ignore_ascii_case(kw),
            ImplicitBoundaryException::AfterPreviousWord { word: kw, prev: allowed_prev } => {
                word.eq_ignore_ascii_case(kw) && allowed_prev.iter().any(|p| p.eq_ignore_ascii_case(prev))
            }
            ImplicitBoundaryException::BeforeOpenParen(kw) => {
                word.eq_ignore_ascii_case(kw)
                    && matches!(
                        next_non_trivia,
                        PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
                    )
            }
            ImplicitBoundaryException::BeforeNextWord { word: kw, next } => {
                word.eq_ignore_ascii_case(kw)
                    && matches!(
                        next_non_trivia,
                        PeekNonTrivia::Token { tok: Token { kind: TokenKind::Word(nw) }, .. }
                            if next.iter().any(|allowed| allowed.eq_ignore_ascii_case(nw))
                    )
            }
            ImplicitBoundaryException::SelectAfterSetOp => word.eq_ignore_ascii_case("SELECT") && state.prev_was_set_op,
            ImplicitBoundaryException::CteMainVerb(kw) => {
                if state.cte_awaits_main && word.eq_ignore_ascii_case(kw) {
                    state.cte_awaits_main = false;
                    if kw.eq_ignore_ascii_case("MERGE") {
                        state.is_merge = true;
                    } else if kw.eq_ignore_ascii_case("INSERT") {
                        state.is_insert = true;
                        state.insert_awaits_source = true;
                    } else if kw.eq_ignore_ascii_case("UPDATE") {
                        state.update_awaits_set = true;
                    }
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::InsertSourceSelect => {
                if word.eq_ignore_ascii_case("SELECT") && state.insert_awaits_source {
                    state.insert_awaits_source = false;
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::CreateViewAsSelect => {
                if word.eq_ignore_ascii_case("SELECT") && state.create_view_awaits_as_select && prev == "AS" {
                    state.create_view_awaits_as_select = false;
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::MergeThenAction(kw) => {
                if state.is_merge && prev == "THEN" && word.eq_ignore_ascii_case(kw) {
                    if kw.eq_ignore_ascii_case("UPDATE") {
                        state.update_awaits_set = true;
                    }
                    true
                } else {
                    false
                }
            }
            ImplicitBoundaryException::AlterTableOnAction(kw) => {
                state.is_alter_table && prev == "ON" && word.eq_ignore_ascii_case(kw)
            }
        };
        if matched {
            exempt = true;
            break;
        }
    }

    Ok(!exempt)
}

enum SkipOutcome<'a> {
    Eof,
    Withhold,
    Semicolon,
    BatchTerminator(&'a str, &'a str),
}

/// Skip tokens in a cut statement through the multi-mode scanner until `;` or a standalone batch terminator (`GO`),
/// preserving S8 cross-semicolon withholding and `MAX_REDACT_TOKENS` accounting. Also says how many tokens it skipped,
/// without the white space.
fn skip_until_terminator<'a>(
    scanner: &mut MultiModeScanner<'a, '_>,
    grammar: &GrammarProfile,
    prev_was_line_start: &mut bool,
) -> Result<(SkipOutcome<'a>, usize), RedactLimit> {
    let mut pending_nl_ws: &'a str = "";
    let mut skipped = 0usize;
    let mut paren_depth = 0usize;
    loop {
        if is_batch_terminator_at(scanner, grammar, 0, *prev_was_line_start)? {
            let RawStep::Token(Token { kind: TokenKind::Word(w) }) = scanner.pop()? else { unreachable!() };
            let ws = if pending_nl_ws.is_empty() { "\n" } else { pending_nl_ws };
            return Ok((SkipOutcome::BatchTerminator(ws, w), skipped));
        }
        match scanner.pop()? {
            RawStep::Eof => return Ok((SkipOutcome::Eof, skipped)),
            RawStep::Withhold => return Ok((SkipOutcome::Withhold, skipped)),
            RawStep::Token(Token { kind: TokenKind::Semicolon }) => return Ok((SkipOutcome::Semicolon, skipped)),
            RawStep::Token(Token { kind: TokenKind::Punct("(") }) => {
                skipped += 1;
                paren_depth += 1;
                if paren_depth > MAX_REDACT_PAREN_DEPTH {
                    return Err(RedactLimit::NestingTooDeep);
                }
                *prev_was_line_start = false;
                pending_nl_ws = "";
            }
            RawStep::Token(Token { kind: TokenKind::Punct(")") }) => {
                skipped += 1;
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
                skipped += 1;
                *prev_was_line_start = false;
                pending_nl_ws = "";
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Expression Redactor (S9)
// ---------------------------------------------------------------------------

fn redact_expression_checked_inner(text: &str, grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    if grammar.modes.is_empty() {
        return Ok("…".to_owned());
    }

    let mut scanner = MultiModeScanner::new(text, grammar);
    let mut items: Vec<StmtItem<'_>> = Vec::new();
    let mut paren_depth = 0usize;
    let mut case_depth = 0usize;
    let mut prev_was_dot = false;
    let mut prev_was_open_paren = false;
    let mut prev_allows_null = false;
    let mut prev_was_pattern_op = false;
    let mut prev_was_line_start = true;
    let mut withheld = false;

    loop {
        if paren_depth == 0 && is_batch_terminator_at(&mut scanner, grammar, 0, prev_was_line_start)? {
            withheld = true;
            break;
        }
        let tok = match scanner.peek(0)? {
            RawStep::Eof => break,
            RawStep::Withhold => {
                withheld = true;
                break;
            }
            RawStep::Token(tok) => tok,
        };

        if matches!(tok.kind, TokenKind::Semicolon) {
            withheld = true;
            break;
        }

        if tok.kind.is_trivia() {
            let _ = scanner.pop()?;
            update_line_start(tok.kind, &mut prev_was_line_start);
            if let Some(t) = tok.kind.trivia_text() {
                items.push(StmtItem::Trivia(t));
            }
            continue;
        }

        // S9: External relation functions cut at ANY paren depth (`name (`), bare or quoted.
        if is_external_relation_call_head(tok.kind, grammar)
            && matches!(
                scanner.peek_non_trivia_from(1, 0)?,
                PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
            )
        {
            withheld = true;
            break;
        }

        // S9 (10:37 Amendment): cut clauses, cut-class leads at every paren depth, and non-subquery statement leads immediately after `(`.
        if !prev_was_dot
            && let TokenKind::Word(w) = tok.kind
            && (match_cut_clause_expr(&mut scanner, grammar, paren_depth)?
                || (paren_depth == 0 && unknown_settings_assignment(&mut scanner, w)?)
                || match_expr_non_template_lead(&mut scanner, grammar, case_depth)?
                || (prev_was_open_paren && match_parenthesized_non_subquery_lead(&mut scanner, grammar)?))
        {
            withheld = true;
            break;
        }

        let _ = scanner.pop()?;
        prev_was_line_start = false;

        match tok.kind {
            TokenKind::Punct("(") => {
                paren_depth += 1;
                if paren_depth > MAX_REDACT_PAREN_DEPTH {
                    return Err(RedactLimit::NestingTooDeep);
                }
                items.push(StmtItem::Raw("("));
                prev_was_dot = false;
                prev_was_open_paren = true;
                prev_allows_null = false;
                prev_was_pattern_op = false;
            }
            TokenKind::Punct(")") => {
                paren_depth = paren_depth.saturating_sub(1);
                items.push(StmtItem::Raw(")"));
                prev_was_dot = false;
                prev_was_open_paren = false;
                prev_allows_null = false;
                prev_was_pattern_op = false;
            }
            TokenKind::Punct(p) if p == "." || p == "..." => {
                items.push(StmtItem::Dot(p));
                prev_was_dot = true;
                prev_was_open_paren = false;
                prev_allows_null = false;
                prev_was_pattern_op = false;
            }
            TokenKind::Punct("…") => {
                items.push(StmtItem::Ellipsis);
                prev_was_dot = false;
                prev_was_open_paren = false;
                prev_allows_null = false;
                prev_was_pattern_op = false;
            }
            TokenKind::Word(w) => {
                if !prev_was_dot {
                    if w.eq_ignore_ascii_case("CASE") {
                        case_depth += 1;
                    } else if w.eq_ignore_ascii_case("END") && case_depth > 0 {
                        case_depth -= 1;
                    }
                }
                let allow_null = prev_allows_null;
                let was_dot = prev_was_dot;
                push_value_token(tok.kind, allow_null, false, &mut items);
                prev_was_dot = false;
                prev_was_open_paren = false;
                prev_allows_null = !was_dot && (w.eq_ignore_ascii_case("IS") || w.eq_ignore_ascii_case("NOT"));
                prev_was_pattern_op = !was_dot && is_pattern_operator(grammar, w);
            }
            other => {
                let was_dot = prev_was_dot;
                let allow_wildcard = prev_was_pattern_op;
                push_value_token(other, false, allow_wildcard, &mut items);
                prev_was_dot = false;
                prev_was_open_paren = false;
                prev_allows_null = false;
                prev_was_pattern_op =
                    !was_dot && matches!(other, TokenKind::Punct(p) if is_pattern_operator(grammar, p));
            }
        }
    }

    if withheld && !matches!(items.last(), Some(StmtItem::Ellipsis)) {
        items.push(StmtItem::Ellipsis);
    }
    Ok(render_items(&items, grammar, &|_| false).unwrap_or_else(|| "…".into()))
}

/// `SETTINGS name =` — a relation named `settings` is not this clause. The value is still a secret
/// on a grammar that does not declare the clause.
fn settings_assignment_at(scanner: &mut MultiModeScanner<'_, '_>, from_buf_idx: usize) -> Result<bool, RedactLimit> {
    let PeekNonTrivia::Token { buf_idx, tok: Token { kind: TokenKind::Word(_) } } =
        scanner.peek_non_trivia_from(from_buf_idx, 0)?
    else {
        return Ok(false);
    };
    Ok(matches!(
        scanner.peek_non_trivia_from(buf_idx + 1, 0)?,
        PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("=") }, .. }
    ))
}

fn unknown_settings_assignment(scanner: &mut MultiModeScanner<'_, '_>, word: &str) -> Result<bool, RedactLimit> {
    if !word.eq_ignore_ascii_case("SETTINGS") {
        return Ok(false);
    }
    settings_assignment_at(scanner, 1)
}

fn match_cut_clause_expr(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    paren_depth: usize,
) -> Result<bool, RedactLimit> {
    for clause in grammar.redact_cut_clauses {
        if paren_depth > 0 && !clause.any_paren_depth {
            continue;
        }
        let Some(after_idx) = match_token_sequence(scanner, 0, clause.words)? else {
            continue;
        };
        let next_is_open_paren = matches!(
            scanner.peek_non_trivia_from(after_idx, 0)?,
            PeekNonTrivia::Token { tok: Token { kind: TokenKind::Punct("(") }, .. }
        );
        if clause.requires_open_paren == next_is_open_paren
            && !(clause.words.len() == 1
                && clause.words[0].eq_ignore_ascii_case("SETTINGS")
                && !settings_assignment_at(scanner, after_idx)?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn match_expr_non_template_lead(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
    case_depth: usize,
) -> Result<bool, RedactLimit> {
    let RawStep::Token(Token { kind: TokenKind::Word(first_word) }) = scanner.peek(0)? else {
        return Ok(false);
    };
    if case_depth > 0 && (first_word.eq_ignore_ascii_case("ELSE") || first_word.eq_ignore_ascii_case("END")) {
        return Ok(false);
    }
    let mut best: Option<(usize, usize)> = None;
    for &lead in grammar.redact_known_non_template_leads {
        if best.is_some_and(|(len, _)| len >= lead.len()) {
            continue;
        }
        if let Some(after_idx) = match_token_sequence(scanner, 0, lead)? {
            best = Some((lead.len(), after_idx));
        }
    }
    let Some((lead_len, after_idx)) = best else {
        return Ok(false);
    };
    match scanner.peek_non_trivia_from(after_idx, 0)? {
        PeekNonTrivia::Eof => Ok(lead_len > 1),
        PeekNonTrivia::Withhold => Ok(true),
        PeekNonTrivia::Token { tok, .. } => Ok(!(lead_len == 1 && is_expr_ordinary_name_follower(tok.kind))),
    }
}

/// Immediately after `(`, only `SELECT`, `WITH`, and `VALUES` may open a statement.
fn match_parenthesized_non_subquery_lead(
    scanner: &mut MultiModeScanner<'_, '_>,
    grammar: &GrammarProfile,
) -> Result<bool, RedactLimit> {
    let RawStep::Token(Token { kind: TokenKind::Word(w) }) = scanner.peek(0)? else {
        return Ok(false);
    };
    if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("WITH") || w.eq_ignore_ascii_case("VALUES") {
        return Ok(false);
    }
    let is_disallowed_lead = grammar.redact_template_leads.iter().any(|lead| lead.eq_ignore_ascii_case(w))
        || ["CREATE", "ALTER", "DROP", "EXPLAIN"].iter().any(|lead| lead.eq_ignore_ascii_case(w));
    if !is_disallowed_lead {
        return Ok(false);
    }
    match scanner.peek_non_trivia_from(1, 0)? {
        PeekNonTrivia::Eof => Ok(false),
        PeekNonTrivia::Withhold => Ok(true),
        PeekNonTrivia::Token { tok, .. } => {
            if is_expr_ordinary_name_follower(tok.kind) {
                return Ok(false);
            }
            if matches!(tok.kind, TokenKind::Punct("(")) && w.eq_ignore_ascii_case("REPLACE") {
                return Ok(false);
            }
            Ok(true)
        }
    }
}

/// A word from a statement-lead table counts as an ordinary column/identifier name in an expression ONLY when the
/// immediately following token is an operator, `.`, `,`, `)`, `]` or end of input (no word, `(`, or literal exemptions).
fn is_expr_ordinary_name_follower(kind: TokenKind<'_>) -> bool {
    matches!(
        kind,
        TokenKind::Punct(
            "=" | "<"
                | ">"
                | "<="
                | ">="
                | "<>"
                | "!="
                | "<=>"
                | "+"
                | "-"
                | "*"
                | "/"
                | "%"
                | ","
                | ")"
                | "]"
                | "."
                | "..."
                | "::"
                | "||"
                | "&&"
                | "&"
                | "|"
                | "^"
                | "~"
                | "<<"
                | ">>"
                | "->"
                | "->>"
                | "#>"
                | "#>>"
                | "@>"
                | "<@"
                | "?&"
                | "?|"
                | "?"
        )
    )
}

/// Redact literal values in a partition bound expression through the S9 expression entry point (keeps no dates).
pub fn redact_partition_bound_for_grammar(bound: &str, grammar: &GrammarProfile) -> String {
    if bound.len() > MAX_REDACT_INPUT_BYTES {
        return "…".to_owned();
    }
    if bound.eq_ignore_ascii_case("default") || bound.eq_ignore_ascii_case("maxvalue") {
        return bound.to_string();
    }
    redact_expression_for_grammar(bound, grammar)
}

/// Validate and redact a standalone single dotted relation identifier chain (1..=4 parts, e.g. `dbo.orders` or
/// `secret_db.dbo.orders`) through the canonical multi-mode scanner.
/// Returns `None` if the input contains whitespace, comments, literals, quotes that can be strings in any modeled
/// mode, control or Unicode format/BiDi characters, extra punctuation, or anything other than an unambiguous chain.
pub fn redact_identifier_chain_for_grammar(name: &str, grammar: &GrammarProfile) -> Option<String> {
    if name.is_empty()
        || name.len() > 256
        || name.chars().any(crate::dialect::is_forbidden_identifier_char)
        || grammar.modes.is_empty()
    {
        return None;
    }
    let mut scanner = MultiModeScanner::new(name, grammar);
    let mut parts: Vec<StmtItem<'_>> = Vec::with_capacity(4);
    let mut expect_part = true;

    loop {
        match scanner.pop().ok()? {
            RawStep::Eof => break,
            RawStep::Withhold => return None,
            RawStep::Token(tok) => {
                if expect_part {
                    match tok.kind {
                        TokenKind::Word(w) if crate::dialect::is_valid_quoted_identifier_content(w) => {
                            parts.push(StmtItem::Word(w))
                        }
                        TokenKind::QuotedIdentifier(raw) if grammar.is_valid_quoted_identifier_token(raw) => {
                            parts.push(StmtItem::QuotedIdent(raw))
                        }
                        TokenKind::Punct("…") if parts.is_empty() => parts.push(StmtItem::Ellipsis),
                        _ => return None,
                    }
                    if parts.len() > 4 {
                        return None;
                    }
                    expect_part = false;
                } else {
                    match tok.kind {
                        TokenKind::Punct(".") => expect_part = true,
                        _ => return None,
                    }
                }
            }
        }
    }

    if expect_part {
        return None;
    }
    if matches!(parts.as_slice(), [StmtItem::Ellipsis]) {
        return None;
    }
    let mut items = Vec::with_capacity(parts.len() * 2);
    for part in parts {
        if !items.is_empty() {
            items.push(StmtItem::Dot("."));
        }
        items.push(part);
    }
    render_items(&items, grammar, &|_| false).filter(|out| !out.is_empty() && out.len() <= 256)
}

/// Redact literals, comments, and markers in an identifier or fragment without statement classification or N2 stripping.
pub fn redact_strings_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    if text.len() > MAX_REDACT_INPUT_BYTES || grammar.modes.is_empty() {
        return "…".to_owned();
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
            Err(_) => return "…".to_owned(),
            Ok(RawStep::Token(tok)) => match tok.kind {
                TokenKind::Whitespace(ws) => out.push_str(ws),
                TokenKind::LineComment(_) | TokenKind::BlockComment => {
                    if let Some(t) = tok.kind.trivia_text() {
                        out.push_str(t);
                    }
                }
                TokenKind::StringLiteral { pattern_mask, .. } => {
                    out.push_str(if prev_was_pattern_op { pattern_mask } else { "'?'" });
                    prev_was_dot = false;
                    prev_was_pattern_op = false;
                }
                TokenKind::AmbiguousDoubleQuote(_) => {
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
                TokenKind::MaskedValue(_) => {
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

// ---------------------------------------------------------------------------
// Prose Redactor v2 (P1–P5 + ProseSource; 10:37 Amendment)
// ---------------------------------------------------------------------------

/// Redact prose under the grammar according to its declared source, returning a typed limit error on overflow.
pub fn redact_prose_checked(text: &str, _grammar: &GrammarProfile, source: ProseSource) -> Result<String, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    if matches!(source, ProseSource::Engine) {
        return Ok("…".to_owned());
    }

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut tokens_seen = 0usize;
    let mut plain_start = 0usize;
    let mut i = 0usize;
    // Output length right before the opener of the most recent closed span whose closer can also open a span
    // (e.g. German low-9 `„` closed by English opener `“`). A later stray closing quote outside any span withholds
    // from that opener rather than from the stray closer (R46b-M3).
    let mut ambiguous_closer_opener_out_len: Option<usize> = None;

    let withhold_from =
        |plain_start: usize, cut_at: usize, out: &mut String, tokens_seen: &mut usize| -> Result<String, RedactLimit> {
            emit_plain_prose(&text[plain_start..cut_at], source, out, tokens_seen)?;
            push_withhold_ellipsis(out);
            Ok(std::mem::take(out))
        };

    let withhold_stray_closer = |plain_start: usize,
                                 cut_at: usize,
                                 ambiguous_out_len: Option<usize>,
                                 out: &mut String,
                                 tokens_seen: &mut usize|
     -> Result<String, RedactLimit> {
        if let Some(opener_len) = ambiguous_out_len {
            out.truncate(opener_len);
            push_withhold_ellipsis(out);
            return Ok(std::mem::take(out));
        }
        emit_plain_prose(&text[plain_start..cut_at], source, out, tokens_seen)?;
        push_withhold_ellipsis(out);
        Ok(std::mem::take(out))
    };

    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');

        // Backtick code fences (P2/P4): any inner delimiter of any kind, different-length backtick run, backslash, or
        // unclosed block comment withholds from the opening fence to EOF.
        if ch == '`' {
            let run_end = prose_backtick_run_end(bytes, i);
            let run_len = run_end - i;
            let Some(end) = scan_prose_backtick(text, i, run_len) else {
                return withhold_from(plain_start, i, &mut out, &mut tokens_seen);
            };
            emit_plain_prose(&text[plain_start..i], source, &mut out, &mut tokens_seen)?;
            bump_prose_token(&mut tokens_seen)?;
            let fence = &text[i..run_end];
            out.push_str(fence);
            out.push('…');
            out.push_str(fence);
            i = end;
            plain_start = i;
            continue;
        }

        // Single quote or right single quotation mark: check P3 apostrophe vs P4 ambiguity vs P2 literal span.
        if ch == '\'' || ch == '\u{2019}' {
            let prefix_start = prose_quote_prefix_start(text, plain_start, i);
            let prefix = &text[prefix_start..i];
            let after_idx = i + ch.len_utf8();
            let tail = &text[after_idx..];

            if is_contraction_tail(tail) {
                if is_valid_p3_apostrophe_prefix(prefix) {
                    i = after_idx;
                    continue;
                }
                // Contraction-shaped quote on a single-letter/non-alpha word (`Plan B's`): ambiguous under P4.
                return withhold_from(plain_start, prefix_start, &mut out, &mut tokens_seen);
            }

            // Plural possessive `<word>'` followed by whitespace or EOF outside a span -> P4 withhold.
            if !prefix.is_empty() && tail.chars().next().is_none_or(char::is_whitespace) {
                if ch == '\u{2019}' {
                    return withhold_stray_closer(
                        plain_start,
                        prefix_start,
                        ambiguous_closer_opener_out_len,
                        &mut out,
                        &mut tokens_seen,
                    );
                }
                return withhold_from(plain_start, prefix_start, &mut out, &mut tokens_seen);
            }

            // Unmatched closing right single quote `’` outside a span -> P4 withhold.
            if ch == '\u{2019}' {
                return withhold_stray_closer(
                    plain_start,
                    prefix_start,
                    ambiguous_closer_opener_out_len,
                    &mut out,
                    &mut tokens_seen,
                );
            }

            // Opening ASCII single-quoted span (P2/P4).
            let Some(end) = scan_prose_ascii_quote(text, i, b'\'') else {
                return withhold_from(plain_start, prefix_start, &mut out, &mut tokens_seen);
            };
            emit_plain_prose(&text[plain_start..prefix_start], source, &mut out, &mut tokens_seen)?;
            bump_prose_token(&mut tokens_seen)?;
            out.push_str("'?'");
            i = end;
            plain_start = i;
            continue;
        }

        // Double-quoted span (P2/P4).
        if ch == '"' {
            let prefix_start = prose_quote_prefix_start(text, plain_start, i);
            let Some(end) = scan_prose_ascii_quote(text, i, b'"') else {
                return withhold_from(plain_start, prefix_start, &mut out, &mut tokens_seen);
            };
            emit_plain_prose(&text[plain_start..prefix_start], source, &mut out, &mut tokens_seen)?;
            bump_prose_token(&mut tokens_seen)?;
            out.push_str("\"?\"");
            i = end;
            plain_start = i;
            continue;
        }

        // Bracket span `[...]` on EVERY grammar (P2/P4).
        if ch == '[' {
            let Some(end) = scan_prose_bracket(text, i) else {
                return withhold_from(plain_start, i, &mut out, &mut tokens_seen);
            };
            emit_plain_prose(&text[plain_start..i], source, &mut out, &mut tokens_seen)?;
            bump_prose_token(&mut tokens_seen)?;
            out.push_str("[…]");
            i = end;
            plain_start = i;
            continue;
        }
        if ch == ']' {
            return withhold_stray_closer(plain_start, i, ambiguous_closer_opener_out_len, &mut out, &mut tokens_seen);
        }

        // Unicode quote pairs and fullwidth forms (P2/P4).
        if let Some(closers) = unicode_quote_closers(ch) {
            let span_start = if ch == '\u{ff3b}' { i } else { prose_quote_prefix_start(text, plain_start, i) };
            let Some((end, closer)) = scan_prose_unicode_quote(text, i, ch, closers) else {
                return withhold_from(plain_start, span_start, &mut out, &mut tokens_seen);
            };
            emit_plain_prose(&text[plain_start..span_start], source, &mut out, &mut tokens_seen)?;
            if closer != ch && unicode_quote_closers(closer).is_some() {
                ambiguous_closer_opener_out_len = Some(out.len());
            }
            bump_prose_token(&mut tokens_seen)?;
            out.push_str(if ch == '\u{ff3b}' { "[…]" } else { "'?'" });
            i = end;
            plain_start = i;
            continue;
        }
        if is_unmatched_unicode_closer(ch) {
            return withhold_stray_closer(plain_start, i, ambiguous_closer_opener_out_len, &mut out, &mut tokens_seen);
        }

        // Dollar-quoted spans (`$$...$$` or `$tag$...$tag$`) on EVERY grammar (P2/P4).
        if ch == '$'
            && let Some(tag_len) = prose_dollar_tag_len(bytes, i)
        {
            let prefix_start = prose_quote_prefix_start(text, plain_start, i);
            let tag = &text[i..i + tag_len];
            let Some(end) = scan_prose_dollar_quote(text, i, tag) else {
                return withhold_from(plain_start, prefix_start, &mut out, &mut tokens_seen);
            };
            emit_plain_prose(&text[plain_start..prefix_start], source, &mut out, &mut tokens_seen)?;
            bump_prose_token(&mut tokens_seen)?;
            out.push_str("'?'");
            i = end;
            plain_start = i;
            continue;
        }

        i += ch.len_utf8();
    }

    emit_plain_prose(&text[plain_start..], source, &mut out, &mut tokens_seen)?;
    Ok(out)
}

fn bump_prose_token(tokens_seen: &mut usize) -> Result<(), RedactLimit> {
    *tokens_seen += 1;
    if *tokens_seen > MAX_REDACT_TOKENS { Err(RedactLimit::TooManyTokens) } else { Ok(()) }
}

fn prose_backtick_run_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && bytes[end] == b'`' {
        end += 1;
    }
    end
}

/// Scan a backtick-fenced prose span (10:37 Amendment): rejects any backslash, any inner delimiter of any kind,
/// any backtick run whose length differs from `run_len`, or any unclosed `/*` block comment.
fn scan_prose_backtick(text: &str, open_pos: usize, run_len: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut j = open_pos + run_len;
    let mut block_comment_depth: usize = 0;
    while j < bytes.len() {
        let ch = text[j..].chars().next()?;
        if ch == '\\' {
            return None;
        }
        if ch == '`' {
            let end = prose_backtick_run_end(bytes, j);
            if end - j == run_len {
                return (block_comment_depth == 0).then_some(end);
            }
            return None;
        }
        if is_prose_quote_char(ch) {
            return None;
        }
        if ch == '$' && prose_dollar_tag_len(bytes, j).is_some() {
            return None;
        }
        if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'*') {
            block_comment_depth = block_comment_depth.saturating_add(1);
            j += 2;
            continue;
        }
        if block_comment_depth > 0 && bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
            block_comment_depth -= 1;
            j += 2;
            continue;
        }
        j += ch.len_utf8();
    }
    None
}

fn prose_quote_prefix_start(text: &str, plain_start: usize, quote_pos: usize) -> usize {
    let before = &text[plain_start..quote_pos];
    // Handle `U&'...'` / `u&'...'` Unicode literal prefix directly adjacent to `'`.
    if let Some(prefix) = before.strip_suffix('&').and_then(|s| s.strip_suffix(['u', 'U']))
        && !prefix.chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return plain_start + prefix.len();
    }
    let mut start = quote_pos;
    for (rel, ch) in before.char_indices().rev() {
        if ch.is_alphanumeric() || ch == '_' {
            start = plain_start + rel;
        } else {
            break;
        }
    }
    start
}

fn is_prose_quote_char(c: char) -> bool {
    matches!(
        c,
        '\'' | '"'
            | '`'
            | '['
            | ']'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{201c}'
            | '\u{201d}'
            | '\u{00ab}'
            | '\u{00bb}'
            | '\u{2039}'
            | '\u{203a}'
            | '\u{201e}'
            | '\u{201a}'
            | '\u{ff07}'
            | '\u{ff02}'
            | '\u{ff3b}'
            | '\u{ff3d}'
    )
}

fn is_valid_p3_apostrophe_prefix(prefix: &str) -> bool {
    if prefix == "I" {
        return true;
    }
    let mut count = 0usize;
    for c in prefix.chars() {
        if !c.is_alphabetic() {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_contraction_tail(tail: &str) -> bool {
    const SUFFIXES: &[&str] = &["re", "ve", "ll", "s", "t", "d", "m"];
    let bytes = tail.as_bytes();
    for &suffix in SUFFIXES {
        if bytes.get(..suffix.len()).is_some_and(|head| head.eq_ignore_ascii_case(suffix.as_bytes())) {
            let next = tail[suffix.len()..].chars().next();
            let valid_boundary = match next {
                None => true,
                Some(c) => !c.is_alphanumeric() && c != '_' && !is_prose_quote_char(c),
            };
            if valid_boundary {
                return true;
            }
        }
    }
    false
}

/// Scan an ASCII single- or double-quoted span in prose (P2/P4, 10:37 Amendment). Returns `None` on any newline,
/// unclosed span, backslash, inner delimiter of any kind (other than doubled own closer), contraction-shaped quote,
/// or closing quote followed directly by a word character.
fn scan_prose_ascii_quote(text: &str, open_pos: usize, quote: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut j = open_pos + 1;
    while j < bytes.len() {
        let ch = text[j..].chars().next()?;
        if ch == '\n' || ch == '\r' || ch == '\\' {
            return None;
        }
        if bytes[j] == quote {
            if bytes.get(j + 1) == Some(&quote) {
                j += 2;
                continue;
            }
            if quote == b'\'' && is_contraction_tail(&text[j + 1..]) {
                return None;
            }
            if text[j + 1..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                return None;
            }
            return Some(j + 1);
        }
        if is_prose_quote_char(ch) {
            return None;
        }
        if ch == '$' && prose_dollar_tag_len(bytes, j).is_some() {
            return None;
        }
        j += ch.len_utf8();
    }
    None
}

/// Scan a bracketed prose span `[...]` (P2/P4, 10:37 Amendment): rejects newlines, backslashes, and any inner
/// delimiter of any kind (including nested `[`), allowing only doubled `]]`.
fn scan_prose_bracket(text: &str, open_pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut j = open_pos + 1;
    while j < bytes.len() {
        let ch = text[j..].chars().next()?;
        if ch == '\n' || ch == '\r' || ch == '\\' {
            return None;
        }
        if ch == ']' {
            if bytes.get(j + 1) == Some(&b']') {
                j += 2;
                continue;
            }
            return Some(j + 1);
        }
        if is_prose_quote_char(ch) {
            return None;
        }
        if ch == '$' && prose_dollar_tag_len(bytes, j).is_some() {
            return None;
        }
        j += ch.len_utf8();
    }
    None
}

fn unicode_quote_closers(open: char) -> Option<&'static [char]> {
    match open {
        '\u{2018}' => Some(&['\u{2019}']),
        '\u{201c}' => Some(&['\u{201d}']),
        '\u{00ab}' => Some(&['\u{00bb}']),
        '\u{2039}' => Some(&['\u{203a}']),
        '\u{201e}' => Some(&['\u{201c}', '\u{201d}']),
        '\u{201a}' => Some(&['\u{2019}']),
        '\u{ff07}' => Some(&['\u{ff07}']),
        '\u{ff02}' => Some(&['\u{ff02}']),
        '\u{ff3b}' => Some(&['\u{ff3d}']),
        _ => None,
    }
}

fn is_unmatched_unicode_closer(c: char) -> bool {
    matches!(c, '\u{201d}' | '\u{00bb}' | '\u{203a}' | '\u{ff3d}')
}

/// Scan a Unicode-quoted prose span (P2/P4, 10:37 Amendment): rejects newlines, backslashes, and any inner delimiter
/// other than its own closer (and doubled symmetric closer). Returns the byte end index and the matched closer char.
fn scan_prose_unicode_quote(text: &str, open_pos: usize, open: char, closers: &[char]) -> Option<(usize, char)> {
    let bytes = text.as_bytes();
    let body_start = open_pos + open.len_utf8();
    let mut j = body_start;
    while j < bytes.len() {
        let ch = text[j..].chars().next()?;
        if ch == '\n' || ch == '\r' || ch == '\\' {
            return None;
        }
        if closers.contains(&ch) {
            let after = j + ch.len_utf8();
            if ch == open && text[after..].starts_with(ch) {
                j = after + ch.len_utf8();
                continue;
            }
            if ch == '\u{2019}' && is_contraction_tail(&text[after..]) {
                return None;
            }
            let word_after_closer = if open == '\u{ff3b}' {
                text[after..].chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            } else {
                text[after..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_')
            };
            if word_after_closer {
                return None;
            }
            return Some((after, ch));
        }
        if is_prose_quote_char(ch) {
            return None;
        }
        if ch == '$' && prose_dollar_tag_len(bytes, j).is_some() {
            return None;
        }
        j += ch.len_utf8();
    }
    None
}

fn prose_dollar_tag_len(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start + 1;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] >= 0x80) {
        j += 1;
    }
    if bytes.get(j) == Some(&b'$') { Some(j + 1 - start) } else { None }
}

/// Scan a dollar-quoted prose span (`$$...$$` or `$tag$...$tag$`, 10:37 Amendment): rejects newlines, backslashes,
/// any inner quote/bracket/backtick delimiter, or any different inner `$tag$` opener.
fn scan_prose_dollar_quote(text: &str, open_pos: usize, tag: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut j = open_pos + tag.len();
    while j < bytes.len() {
        let ch = text[j..].chars().next()?;
        if ch == '\n' || ch == '\r' || ch == '\\' {
            return None;
        }
        if ch == '$' {
            if text[j..].starts_with(tag) {
                let after = j + tag.len();
                if text[after..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    return None;
                }
                return Some(after);
            }
            if prose_dollar_tag_len(bytes, j).is_some() {
                return None;
            }
        }
        if is_prose_quote_char(ch) {
            return None;
        }
        j += ch.len_utf8();
    }
    None
}

/// Emit plain prose outside quoted spans, applying P5 (Product) or all-number masking (User).
fn emit_plain_prose(
    chunk: &str,
    source: ProseSource,
    out: &mut String,
    tokens_seen: &mut usize,
) -> Result<(), RedactLimit> {
    let bytes = chunk.as_bytes();
    let mut i = 0usize;
    let mut prev_is_word = false;

    while i < bytes.len() {
        let ch = chunk[i..].chars().next().unwrap_or('\0');
        let tail = &chunk[i..];

        if !prev_is_word {
            if is_guid(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += 36;
                prev_is_word = false;
                continue;
            }
            if let Some(len) = match_ipv6(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += len;
                prev_is_word = false;
                continue;
            }
            if let Some(len) = match_ipv4_opt_port(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += len;
                prev_is_word = false;
                continue;
            }
            if let Some(len) = match_hex_literal(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += len;
                prev_is_word = false;
                continue;
            }
            if let Some(len) = match_currency(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += len;
                prev_is_word = false;
                continue;
            }
            if let Some(len) = match_hyphenated_digits(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += len;
                prev_is_word = false;
                continue;
            }
            if bytes[i].is_ascii_digit() {
                let (num_len, digit_count) = scan_prose_number(&bytes[i..]);
                bump_prose_token(tokens_seen)?;
                let mask = match source {
                    ProseSource::User => true,
                    ProseSource::Product => digit_count >= 3 && !followed_by_p5_unit(&tail[num_len..]),
                    ProseSource::Engine => true,
                };
                if mask {
                    out.push('?');
                } else {
                    out.push_str(&tail[..num_len]);
                }
                i += num_len;
                prev_is_word = false;
                continue;
            }
        } else if matches!(source, ProseSource::User | ProseSource::Engine) {
            // R43b-M1: on User prose, mask embedded/word-attached hex literals and digits (`ticket123456`, `order_987654`, `v1.4.2`).
            if let Some(len) = match_hex_literal(tail) {
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += len;
                prev_is_word = false;
                continue;
            }
            if bytes[i].is_ascii_digit() {
                let (num_len, _) = scan_prose_number(&bytes[i..]);
                bump_prose_token(tokens_seen)?;
                out.push('?');
                i += num_len;
                prev_is_word = false;
                continue;
            }
        }

        out.push(ch);
        prev_is_word = ch.is_alphabetic() || ch == '_';
        i += ch.len_utf8();
    }
    Ok(())
}

fn match_hex_literal(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    if bytes.first() != Some(&b'0') || !matches!(bytes.get(1), Some(b'x' | b'X')) {
        return None;
    }
    let mut i = 2usize;
    let mut saw_hex = false;
    while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
        if bytes[i].is_ascii_hexdigit() {
            saw_hex = true;
        }
        i += 1;
    }
    if !saw_hex {
        return None;
    }
    if tail[i..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some(i)
}

fn match_currency(tail: &str) -> Option<usize> {
    let first = tail.chars().next()?;
    if !matches!(first, '$' | '\u{20ac}' | '\u{00a3}' | '\u{00a5}' | '\u{20b9}') {
        return None;
    }
    let rest = &tail[first.len_utf8()..];
    if !rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let (num_len, _) = scan_prose_number(rest.as_bytes());
    Some(first.len_utf8() + num_len)
}

fn match_ipv4_opt_port(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    let mut i = 0usize;
    for octet in 0..4 {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() && i - start < 3 {
            i += 1;
        }
        if i == start {
            return None;
        }
        if bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        let val: u16 = tail[start..i].parse().ok()?;
        if val > 255 {
            return None;
        }
        if octet < 3 {
            if bytes.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    if bytes.get(i) == Some(&b'.') {
        return None;
    }
    // Optional `:port` suffix (`10.20.30.40:5432`).
    if bytes.get(i) == Some(&b':') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
        let port_start = i + 1;
        let mut p = port_start;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p - port_start <= 5 {
            i = p;
        }
    }
    if tail[i..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some(i)
}

fn match_ipv6(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    if !bytes.first().is_some_and(|b| b.is_ascii_hexdigit() || *b == b':') {
        return None;
    }
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
        i += 1;
    }
    // R43b-M1: IPv4-mapped / IPv4-compatible IPv6 (`::ffff:192.0.2.128`, `::192.0.2.128`, `0:0:0:0:0:ffff:192.0.2.128`).
    if bytes.get(i) == Some(&b'.')
        && let Some(colon_pos) = tail[..i].rfind(':')
        && let Some(ipv4_len) = match_ipv4_opt_port(&tail[colon_pos + 1..])
    {
        let prefix = &tail[..=colon_pos];
        let colons = prefix.bytes().filter(|&b| b == b':').count();
        let has_double = prefix.contains("::");
        let valid_prefix = !prefix.contains(":::")
            && prefix.matches("::").count() <= 1
            && ((has_double && (2..=6).contains(&colons)) || (!has_double && colons == 6))
            && prefix.split(':').all(|group| group.len() <= 4);
        if valid_prefix {
            return Some(colon_pos + 1 + ipv4_len);
        }
    }
    let cand = &tail[..i];
    if cand.len() < 3 || !cand.contains(':') {
        return None;
    }
    if tail[i..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let colons = cand.bytes().filter(|&b| b == b':').count();
    let has_double = cand.contains("::");
    if !(2..=7).contains(&colons) || (!has_double && colons != 7) {
        return None;
    }
    if cand.contains(":::") || cand.matches("::").count() > 1 {
        return None;
    }
    let mut any_hex = false;
    for group in cand.split(':') {
        if group.len() > 4 {
            return None;
        }
        if !group.is_empty() {
            any_hex = true;
        }
    }
    any_hex.then_some(i)
}

fn match_hyphenated_digits(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let mut groups = 1usize;
    while bytes.get(i) == Some(&b'-') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        groups += 1;
    }
    if groups < 2 {
        return None;
    }
    if tail[i..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some(i)
}

fn scan_prose_number(bytes: &[u8]) -> (usize, usize) {
    let mut i = 0usize;
    let mut digits = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        digits += 1;
    }
    while bytes.get(i) == Some(&b',')
        && bytes.get(i + 1..i + 4).is_some_and(|tri| tri.iter().all(u8::is_ascii_digit))
        && !bytes.get(i + 4).is_some_and(u8::is_ascii_digit)
    {
        i += 4;
        digits += 3;
    }
    if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
    }
    (i, digits)
}

/// Closed measurement-unit allow-list for Product prose (P5).
const P5_UNITS: &[&str] = &[
    "seconds", "minutes", "sessions", "indexes", "columns", "queries", "threads", "workers", "blocks", "tables",
    "hours", "pages", "calls", "scans", "plans", "/min", "/day", "rows", "runs", "days", "/hr", "KiB", "MiB", "GiB",
    "TiB", "ms", "µs", "ns", "KB", "MB", "GB", "TB", "/s", "%", "×", "x", "B", "s",
];

fn followed_by_p5_unit(tail: &str) -> bool {
    let rest = tail.strip_prefix(' ').unwrap_or(tail);
    for &unit in P5_UNITS {
        if let Some(after) = rest.strip_prefix(unit) {
            let ends_alpha = unit.chars().next_back().is_some_and(char::is_alphabetic);
            let boundary_ok =
                if ends_alpha { !after.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') } else { true };
            if boundary_ok {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::{
        DashCommentRule, DollarQuote, HashLineComment, IdentifierQuote, LineCommentEnd, PredicateCase, PreviewLimit,
        SettingTextLiteral,
    };

    pub(super) fn dual_mode_grammar() -> GrammarProfile {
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
            regular_identifier: crate::dialect::RegularIdentifier::ASCII_WORD,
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
            counter_return: None,
            implicit_statement_boundary: None,
            maintenance: None,
            redact_template_leads: &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "VALUES", "TABLE"],
            redact_ddl_modifiers: &["UNIQUE"],
            redact_definition_kinds: &[],
            own_syntax: None,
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
            compilation_recheck_directive: None,
        }
    }

    /// Nothing is hidden where the server left out a whole list. Dots beside a word could join it to a name.
    #[test]
    fn dots_are_only_a_left_out_list_if_they_stand_alone_in_brackets_or_behind_a_value() {
        let shown = |sql: &str| redact_sql_for_grammar(sql, &dual_mode_grammar());
        for whole in [
            "SELECT id FROM orders WHERE state IN (...) AND total > ?",
            "SELECT id FROM orders LIMIT ?, ...",
            "SELECT LEFT(name, ?, ...) FROM orders",
        ] {
            assert_eq!(shown(whole), whole);
        }
        for place in
            ["IN (...CANARY)", "IN (CANARY...)", "= ?, ...CANARY", "= ?, CANARY, ...", "= CANARY, ...", "OR ? = ..."]
        {
            assert_eq!(shown(&format!("SELECT id FROM orders WHERE state {place}")), "…", "{place}");
        }
    }

    /// The forms in which the engines' reads name the key of an index.
    #[test]
    fn the_key_of_an_index_keeps_its_name_and_loses_the_literals_of_an_expression() {
        let grammar = dual_mode_grammar();
        for name in ["Order Details", "2024 total", "note(8)", "note(8) DESC", "created_at DESC"] {
            assert_eq!(redact_key_for_grammar(name, &grammar), name);
        }
        for (key, shown) in [
            ("(price * 100)", "(price * ?)"),
            ("(price * 100) DESC", "(price * ?) DESC"),
            ("substr(code, 2)", "substr(code, ?)"),
            ("coalesce(status, 'open')", "coalesce(status, '?')"),
            ("(f(5))", "(f(?))"),
            ("(8)", "(?)"),
        ] {
            assert_eq!(redact_key_for_grammar(key, &grammar), shown);
        }
    }

    #[test]
    fn the_end_of_a_batch_ends_an_expression_only_outside_its_brackets() {
        let grammar = GrammarProfile { redact_batch_terminator: Some("DONE"), ..dual_mode_grammar() };
        let ended = redact_expression_for_grammar("total = 7\nDONE\nnote", &grammar);
        assert!(ended.starts_with("total = ?") && ended.ends_with('…') && !ended.contains("note"), "{ended}");
        let bracketed = redact_expression_for_grammar("(total +\nDONE\n= 7)", &grammar);
        assert_eq!(bracketed, "(total +\nDONE\n= ?)");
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
        let run = run_statements(&wide, &grammar, &|_| false, false).unwrap();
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

    #[test]
    fn a_statement_that_is_too_long_keeps_its_beginning_and_says_so() {
        let grammar = dual_mode_grammar();
        let shown = |sql: &str| {
            let shown = redact_long_sql(sql, &grammar, &|_| false);
            (shown.text, shown.is_cut)
        };
        assert_eq!(shown("SELECT 1"), ("SELECT ?".into(), false));
        let too_large = format!("SELECT a, '{}'", "x".repeat(MAX_REDACT_INPUT_BYTES));
        assert_eq!(shown(&too_large), ("SELECT a, ".into(), true));
        let too_deep = format!("SELECT {}1", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(shown(&too_deep), ("SELECT ".into(), true));
        let deep_from_the_start = format!("SELECT {}1", "( ".repeat(MAX_REDACT_PAREN_DEPTH + 2));
        assert_eq!(shown(&deep_from_the_start), ("…".into(), true));
        let unknown = format!("REFRESH {}", "a, ".repeat(MAX_REDACT_TOKENS));
        assert_eq!(shown(&unknown), ("…".into(), true));

        // What comes after the beginning isn't read again, however much it is.
        let values = |count: usize| format!("SELECT a . b FROM t WHERE c IN ({}1)", "1, ".repeat(count));
        let (many, ten_times) = (shown(&values(MAX_REDACT_TOKENS)), shown(&values(10 * MAX_REDACT_TOKENS)));
        assert!(many.0.starts_with("SELECT a . b FROM t WHERE c IN (?, ?, ") && many.1);
        assert_eq!(many, ten_times);
        assert!((16_000..=16_384).contains(&many.0.len()), "a page or two, and not {} bytes", many.0.len());
    }

    /// Without its first character, the rest of such a name would be a number and be hidden.
    #[test]
    fn a_name_that_begins_with_an_underscore_is_shown() {
        let shown = redact_sql_for_grammar("SELECT _2026, _total FROM _7 WHERE _id = 7", &dual_mode_grammar());
        assert_eq!(shown, "SELECT _2026, _total FROM _7 WHERE _id = ?");
    }

    #[test]
    fn the_beginning_of_a_text_ends_after_a_whole_word() {
        for (end, dropped) in
            [("bc", 2), ("b,", 0), ("b\n", 0), ("b,cde ", 0), ("b, c.d", 3), ("b . ", 3), ("b . c", 4)]
        {
            let beginning = format!("  {end}");
            assert_eq!(complete_beginning(&beginning).len(), beginning.len() - dropped, "{end:?}");
        }
        assert_eq!(complete_beginning("ééé"), "");
        let grammar = dual_mode_grammar();
        let long = format!("SELECT {}", "é".repeat(MAX_REDACT_INPUT_BYTES / 2));
        assert_eq!(redact_long_sql(&long, &grammar, &|_| false).text, "SELECT ", "the room ends within a letter");
    }

    /// A quote glued to an identifier shifts the next literal's boundaries and would emit its body as a name.
    #[test]
    fn a_quote_glued_to_an_identifier_does_not_expose_the_next_literal() {
        let grammar = dual_mode_grammar();
        let leaked = redact_sql_for_grammar("SELECT c FROM s.t' WHERE c = 'ZzqVal9mX4qR'", &grammar);
        assert!(!leaked.contains("ZzqVal"), "{leaked}");
        assert!(leaked.contains('…'), "{leaked}");
        let national = redact_sql_for_grammar("SELECT c FROM t WHERE c = N'ZzqVal9mX4qR'", &grammar);
        assert!(!national.contains("ZzqVal"), "{national}");
        assert_eq!(redact_sql_for_grammar(&leaked, &grammar), leaked);
        let masked = "SELECT ä'?' FROM orders";
        assert_eq!(redact_sql_for_grammar(masked, &grammar), masked);
    }

    /// A `#` line on a grammar that does not declare hash comments is still a comment body, not a name.
    #[test]
    fn a_hash_line_on_a_grammar_without_hash_comments_does_not_keep_its_body() {
        let grammar = dual_mode_grammar();
        let sql = "SELECT c FROM t WHERE c = 1\n# ZzqVal9mX4qR\nAND d = 2";
        let out = redact_sql_for_grammar(sql, &grammar);
        assert!(!out.contains("ZzqVal"), "{out}");
        assert!(out.contains("# …"), "{out}");
        assert!(out.contains("AND d"), "{out}");
        assert_eq!(redact_sql_for_grammar(&out, &grammar), out);
        let xor = redact_sql_for_grammar("SELECT a # b FROM t", &grammar);
        assert!(xor.contains(" b "), "{xor}");
        let json_op = redact_sql_for_grammar("SELECT a #> b FROM t", &grammar);
        assert!(json_op.contains(" b "), "{json_op}");
    }

    /// A `$tag$…$tag$` opener on a grammar that does not declare dollar quotes withholds the rest.
    #[test]
    fn a_dollar_quote_on_a_grammar_without_dollar_quotes_does_not_keep_its_body() {
        let grammar = dual_mode_grammar();
        let sql = "SELECT c FROM t WHERE d = $secret_tag$ZzqVal9mX4qR$secret_tag$";
        let out = redact_sql_for_grammar(sql, &grammar);
        assert_eq!(out, "SELECT c FROM t WHERE d = …");
        assert_eq!(redact_sql_for_grammar(&out, &grammar), out);
    }

    /// An unrecognized first token emits bare `…` and none of the following UUID bytes.
    #[test]
    fn an_unrecognized_lead_does_not_keep_a_following_uuid() {
        let grammar = dual_mode_grammar();
        let sql = format!("{}deadbeef-1234-5678-9abc-def012345678", "x".repeat(53));
        let out = redact_sql_for_grammar(&sql, &grammar);
        assert_eq!(out, "…");
        assert_eq!(redact_sql_for_grammar(&out, &grammar), out);
    }
}
