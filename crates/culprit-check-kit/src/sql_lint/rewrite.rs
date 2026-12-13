//! Recognize complete source shapes eligible for lint edits.
//!
//! Uses a single linear [`culprit_model::sql::lexer::lex_with_spans`] pass per grammar mode to prove statement
//! boundaries, and exposes grammar-aware [`RewriteCursor`] primitives for both portable rules and engine contributions.

use std::ops::Range;

use culprit_model::Profile;
use culprit_model::dialect::{GrammarProfile, HashLineComment};
use culprit_model::sql::block_comment_end;
use culprit_model::sql::lexer::{LexError, is_word_start, lex_with_spans};
use culprit_model::sql::scanner::{RawSpan, ScanOptions, scan_spanned};

use super::lex::StatementSpan;
use super::{MAX_LINT_SQL_BYTES, MAX_LINT_STATEMENTS, SqlLintContribution, SqlLintRefusal};

pub fn confirmed_statement_spans(sql: &str, grammar: &GrammarProfile) -> Vec<Range<usize>> {
    try_confirmed_statement_spans(sql, grammar).unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpanKind {
    Whitespace,
    LineComment,
    OpaqueText,
    BlockComment,
    StringLiteral { double_quoted: bool },
    QuotedIdentifier { double_quoted: bool },
    DollarString,
    Placeholder,
    Marker,
    Guid,
    Number,
    Word,
    Semicolon,
    Punct,
}

impl SpanKind {
    fn of(span: RawSpan<'_>) -> Self {
        match span {
            RawSpan::Whitespace(_) => Self::Whitespace,
            RawSpan::LineComment { .. } => Self::LineComment,
            RawSpan::OpaqueText(_) => Self::OpaqueText,
            RawSpan::BlockComment { .. } => Self::BlockComment,
            RawSpan::StringLiteral { quote, .. } => Self::StringLiteral { double_quoted: quote == '"' },
            RawSpan::QuotedIdentifier { open, .. } => Self::QuotedIdentifier { double_quoted: open == '"' },
            RawSpan::DollarString { .. } => Self::DollarString,
            RawSpan::Placeholder(_) => Self::Placeholder,
            RawSpan::Marker(_) => Self::Marker,
            RawSpan::Guid(_) => Self::Guid,
            RawSpan::Number(_) => Self::Number,
            RawSpan::Word(_) => Self::Word,
            RawSpan::Semicolon => Self::Semicolon,
            RawSpan::Punct(_) => Self::Punct,
        }
    }
}

fn spans_agree(a: (usize, usize, SpanKind), b: (usize, usize, SpanKind), grammar: &GrammarProfile) -> bool {
    if a == b {
        return true;
    }
    grammar.unambiguous_double_quoted_identifiers
        && a.0 == b.0
        && a.1 == b.1
        && matches!(
            (a.2, b.2),
            (SpanKind::QuotedIdentifier { double_quoted: true }, SpanKind::StringLiteral { double_quoted: true })
                | (SpanKind::StringLiteral { double_quoted: true }, SpanKind::QuotedIdentifier { double_quoted: true })
        )
}

/// Fail closed when the canonical scanner in `culprit-model` sees an unclosed delimiter or
/// diverging token spans (position or kind) across the engine's modeled quoting and backslash modes.
fn canonical_scanner_is_unambiguous(sql: &str, grammar: &GrammarProfile) -> bool {
    let compare_modes = grammar.modes.len() > 1;
    let mut baseline: Option<Vec<(usize, usize, SpanKind)>> = None;
    for &mode in grammar.modes {
        let mut bounds = Vec::new();
        let mut unclosed = false;
        scan_spanned(sql, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
            let is_unclosed = matches!(
                span,
                RawSpan::BlockComment { closed: false, .. }
                    | RawSpan::StringLiteral { closed: false, .. }
                    | RawSpan::QuotedIdentifier { closed: false, .. }
                    | RawSpan::DollarString { closed: false, .. }
            );
            if is_unclosed {
                unclosed = true;
                return false;
            }
            if compare_modes {
                bounds.push((start, end, SpanKind::of(span)));
            }
            true
        });
        if unclosed {
            return false;
        }
        if compare_modes {
            match &baseline {
                None => baseline = Some(bounds),
                Some(expected)
                    if expected.len() != bounds.len()
                        || !expected.iter().zip(&bounds).all(|(&a, &b)| spans_agree(a, b, grammar)) =>
                {
                    return false;
                }
                Some(_) => {}
            }
        }
    }
    true
}

pub fn try_confirmed_statement_spans(
    sql: &str,
    grammar: &GrammarProfile,
) -> std::result::Result<Vec<Range<usize>>, SqlLintRefusal> {
    if sql.len() > MAX_LINT_SQL_BYTES {
        return Err(SqlLintRefusal::InputTooLarge { bytes: sql.len(), max_bytes: MAX_LINT_SQL_BYTES });
    }
    // Keep rewrite eligibility unchanged on scripts with bare CR, independent of diagnostic boundaries.
    if sql.match_indices('\r').any(|(offset, _)| sql.as_bytes().get(offset + 1) != Some(&b'\n')) {
        return Ok(Vec::new());
    }
    if !canonical_scanner_is_unambiguous(sql, grammar) {
        return Ok(Vec::new());
    }
    let check_unrecognized_hash = grammar.hash_line_comment == HashLineComment::SpaceOrBang;
    let bytes = sql.as_bytes();
    let mut readings = Vec::with_capacity(grammar.modes.len());
    let mut untrusted_hash: Option<usize> = None;

    for &mode in grammar.modes {
        let mut spans = Vec::new();
        let mut too_many = false;
        let mut start = None;
        let mut end = 0;
        let mut mode_hash: Option<usize> = None;
        let mut stmt_hash: Option<usize> = None;
        let result = lex_with_spans(sql, grammar, mode, &mut Vec::new(), &mut |_| {}, &mut |_| {}, &mut |token| {
            if too_many {
                return;
            }
            let first = bytes[token.start];
            if first == b';' {
                if let Some(s) = start.take() {
                    if spans.len() >= MAX_LINT_STATEMENTS {
                        too_many = true;
                        return;
                    }
                    spans.push(s..token.end);
                    if let Some(h) = stmt_hash.take() {
                        mode_hash = Some(mode_hash.map_or(h, |prev| prev.min(h)));
                    }
                }
            } else {
                start.get_or_insert(token.start);
                end = token.end;
                if check_unrecognized_hash && stmt_hash.is_none() {
                    if first == b'#' && token.len() == 1 {
                        stmt_hash = Some(token.start);
                    } else if is_word_start(first)
                        && let Some(rel) = bytes[token.start..token.end].iter().position(|b| *b == b'#')
                    {
                        stmt_hash = Some(token.start + rel);
                    }
                }
            }
        });
        if too_many {
            return Err(SqlLintRefusal::TooManyStatements { max_statements: MAX_LINT_STATEMENTS });
        }
        if result.is_err() {
            return Ok(Vec::new());
        }
        if let Some(s) = start {
            if spans.len() >= MAX_LINT_STATEMENTS {
                return Err(SqlLintRefusal::TooManyStatements { max_statements: MAX_LINT_STATEMENTS });
            }
            spans.push(s..end);
            if let Some(h) = stmt_hash.take() {
                mode_hash = Some(mode_hash.map_or(h, |prev| prev.min(h)));
            }
        }
        if let Some(h) = mode_hash {
            untrusted_hash = Some(untrusted_hash.map_or(h, |prev| prev.min(h)));
        }
        readings.push(spans);
    }

    let mut readings = readings.into_iter();
    let mut confirmed = readings.next().unwrap_or_default();
    let remaining = readings.as_slice();
    confirmed.retain(|span| {
        untrusted_hash.is_none_or(|offset| span.end <= offset)
            && remaining.iter().all(|other| has_span(other, span.start, span.end))
    });
    Ok(confirmed)
}

fn has_span(spans: &[Range<usize>], start: usize, end: usize) -> bool {
    spans.binary_search_by_key(&start, |span| span.start).is_ok_and(|at| spans[at].end == end)
}

fn sql_comment<'a>(grammar: &GrammarProfile, text: &'a str) -> Result<Option<&'a str>, LexError> {
    let bytes = text.as_bytes();
    if text.starts_with("/*") {
        if grammar.executable_comments && (text.starts_with("/*!") || text.starts_with("/*M!")) {
            return Err(LexError::ExecutableComment);
        }
        return block_comment_end(bytes, 0, grammar.nested_block_comments).map(|end| Some(&text[..end]));
    }
    Ok(grammar.line_comment(text, grammar.read_dash_comment).map(|(_, end)| &text[..end]))
}

#[derive(Clone, Copy)]
pub struct SourceName<'a> {
    pub text: &'a str,
    pub schema: Option<&'a str>,
    pub leaf: &'a str,
}

/// Bind diagnostic statement boundaries to the same SQL and grammar used to admit edits.
/// A caller can inspect the statements but cannot mint a confirmation from arbitrary offsets.
pub struct LintScript<'a> {
    sql: &'a str,
    grammar: &'a GrammarProfile,
    spans: Vec<StatementSpan>,
}

impl<'a> LintScript<'a> {
    pub fn parse(sql: &'a str, grammar: &'a GrammarProfile) -> Result<Self, SqlLintRefusal> {
        let spans = super::try_split_statement_spans(sql, grammar)?;
        Ok(Self { sql, grammar, spans })
    }

    pub fn spans(&self) -> &[StatementSpan] {
        &self.spans
    }

    pub fn confirmations(&self) -> Result<impl Iterator<Item = Option<ConfirmedStatement<'a>>> + '_, SqlLintRefusal> {
        let accepted = try_confirmed_statement_spans(self.sql, self.grammar)?;
        Ok(self.spans.iter().map(move |span| ConfirmedStatement::read(self.sql, span, &accepted)))
    }
}

#[derive(Clone, Copy)]
pub struct ConfirmedStatement<'a> {
    original: &'a str,
    visible_start: usize,
    visible_end: usize,
}

impl<'a> ConfirmedStatement<'a> {
    fn read(sql: &'a str, span: &StatementSpan, confirmed_spans: &[Range<usize>]) -> Option<Self> {
        has_span(confirmed_spans, span.start, span.end).then(|| Self {
            original: &sql[span.segment_start..span.segment_end],
            visible_start: span.start - span.segment_start,
            visible_end: span.end - span.segment_start,
        })
    }

    pub fn cursor(&self, profile: &'a Profile) -> RewriteCursor<'a> {
        RewriteCursor::new(profile, self.original)
    }

    /// Finish an edit that preserves the statement body and only inserts or appends clauses.
    pub fn accept_in_place(
        &self,
        start: usize,
        end: usize,
        cursor: &mut RewriteCursor<'a>,
    ) -> Option<AcceptedSpan<'a>> {
        if start < self.visible_start || end > self.visible_end {
            return None;
        }
        let (terminated, _) = cursor.finish()?;
        Some(AcceptedSpan {
            body_start: start,
            leading: &self.original[self.visible_start..start],
            body: &self.original[start..end],
            trailing: &self.original[end..self.visible_end],
            terminated,
        })
    }

    /// Finish an edit that rewrites the whole statement body, refusing if interior comments would be dropped.
    pub fn accept_restructure(
        &self,
        start: usize,
        end: usize,
        leading_comments: usize,
        cursor: &mut RewriteCursor<'a>,
    ) -> Option<AcceptedSpan<'a>> {
        if start < self.visible_start || end > self.visible_end {
            return None;
        }
        let (terminated, comments) = cursor.finish()?;
        if comments != leading_comments {
            return None;
        }
        Some(AcceptedSpan {
            body_start: start,
            leading: &self.original[self.visible_start..start],
            body: &self.original[start..end],
            trailing: &self.original[end..self.visible_end],
            terminated,
        })
    }
}

#[derive(Clone, Copy)]
pub struct AcceptedSpan<'a> {
    body_start: usize,
    body: &'a str,
    trailing: &'a str,
    leading: &'a str,
    terminated: bool,
}

impl AcceptedSpan<'_> {
    pub fn replace(&self, body: &str) -> String {
        let terminator = if self.terminated { "" } else { ";" };
        format!("{}{body}{}{terminator}", self.leading, self.trailing)
    }

    pub fn append(&self, clause: &str) -> String {
        self.replace(&format!("{}{clause}", self.body))
    }

    pub fn insert(&self, at: usize, clause: &str) -> String {
        let (before, after) = self.body.split_at(at - self.body_start);
        self.replace(&format!("{before}{clause}{after}"))
    }
}

pub struct AlterForeignKeyRewrite<'a> {
    pub table: SourceName<'a>,
    pub keys: Vec<&'a str>,
}

pub struct AlterTableRewrite<'a> {
    pub alter_target: Option<SourceName<'a>>,
    pub fk: Option<AlterForeignKeyRewrite<'a>>,
}

impl<'a> AlterTableRewrite<'a> {
    pub fn read(
        profile: &'a Profile,
        contribution: &SqlLintContribution,
        confirmed: Option<ConfirmedStatement<'a>>,
    ) -> Self {
        let Some(confirmed) = confirmed else {
            return Self { alter_target: None, fk: None };
        };
        let mut cursor = confirmed.cursor(profile);
        let Some(verb) = cursor.identifier() else {
            return Self { alter_target: None, fk: None };
        };
        if !verb.text.eq_ignore_ascii_case("ALTER") || !cursor.keyword("TABLE") {
            return Self { alter_target: None, fk: None };
        }
        let start = verb.start;
        let if_exists = cursor.keywords(&["IF", "EXISTS"]);
        let only = cursor.keyword("ONLY");
        let alter_target = cursor.name();
        let fk = alter_target.filter(|_| !if_exists && !only).and_then(|table| {
            cursor.keyword("ADD").then_some(())?;
            if cursor.keyword("CONSTRAINT") {
                cursor.identifier_name()?;
            }
            cursor.keywords(&["FOREIGN", "KEY"]).then_some(())?;
            let keys = cursor.keys(false)?;
            cursor.keyword("REFERENCES").then_some(())?;
            cursor.name()?;
            let parent_keys = cursor.keys(false)?;
            if parent_keys.iter().any(|key| profile.is_reserved_identifier(key)) {
                return None;
            }
            if !contribution.fk_trailing_keywords.is_empty() {
                cursor.keywords(contribution.fk_trailing_keywords);
            }
            let end = cursor.pos();
            confirmed.accept_in_place(start, end, &mut cursor)?;
            Some(AlterForeignKeyRewrite { table, keys })
        });
        Self { alter_target, fk }
    }
}

#[derive(Clone, Copy)]
pub struct CursorToken<'a> {
    pub text: &'a str,
    pub start: usize,
}

#[derive(Clone, Copy)]
pub struct RewriteCursor<'a> {
    profile: &'a Profile,
    source: &'a str,
    pos: usize,
    comments: usize,
}

impl<'a> RewriteCursor<'a> {
    fn new(profile: &'a Profile, source: &'a str) -> Self {
        Self { profile, source, pos: 0, comments: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn comments(&self) -> usize {
        self.comments
    }

    fn trivia(&mut self) -> Option<()> {
        loop {
            let trimmed = self.source[self.pos..].trim_start_matches([' ', '\t', '\r', '\n', '\x0b', '\x0c']);
            self.pos = self.source.len() - trimmed.len();
            match sql_comment(self.profile.grammar(), trimmed).ok()? {
                Some(comment) => {
                    self.pos += comment.len();
                    self.comments += 1;
                }
                None => return Some(()),
            }
        }
    }

    fn take(&mut self, read: impl FnOnce(&'a str) -> Option<&'a str>) -> Option<CursorToken<'a>> {
        let mut test = *self;
        test.trivia()?;
        let start = test.pos;
        let text = read(&test.source[start..])?;
        test.pos += text.len();
        *self = test;
        Some(CursorToken { text, start })
    }

    pub fn keyword(&mut self, word: &str) -> bool {
        let grammar = self.profile.grammar();
        self.take(|source| {
            culprit_model::dialect::statement_identifier_prefix_for_grammar(grammar, source)
                .filter(|token| token.eq_ignore_ascii_case(word))
        })
        .is_some()
    }

    pub fn keywords(&mut self, words: &[&str]) -> bool {
        let mut test = *self;
        if words.iter().all(|word| test.keyword(word)) {
            *self = test;
            true
        } else {
            false
        }
    }

    pub fn punctuation(&mut self, ch: char) -> bool {
        self.take(|source| source.starts_with(ch).then(|| &source[..ch.len_utf8()])).is_some()
    }

    pub fn identifier(&mut self) -> Option<CursorToken<'a>> {
        let grammar = self.profile.grammar();
        self.take(|source| culprit_model::dialect::statement_identifier_prefix_for_grammar(grammar, source))
    }

    pub fn identifier_name(&mut self) -> Option<CursorToken<'a>> {
        self.identifier().filter(|token| !self.profile.is_reserved_identifier(token.text))
    }

    pub fn name(&mut self) -> Option<SourceName<'a>> {
        let first = self.identifier_name()?;
        let mut look = *self;
        // A failed trivia scan (including executable comments) cannot prove a complete target.
        look.trivia()?;
        if !look.source[look.pos..].starts_with('.') {
            return self.name_ends_at(&look).then_some(SourceName { text: first.text, schema: None, leaf: first.text });
        }
        let comments = self.comments;
        self.punctuation('.');
        let second = self.identifier_name()?;
        let mut look = *self;
        look.trivia()?;
        // A comment within a qualification is not part of either identifier token.
        if self.comments != comments || look.source[look.pos..].starts_with('.') || !self.name_ends_at(&look) {
            return None;
        }
        Some(SourceName { text: &self.source[first.start..self.pos], schema: Some(first.text), leaf: second.text })
    }

    fn name_ends_at(&self, after_trivia: &Self) -> bool {
        let tail = &self.source[self.pos..];
        self.pos != after_trivia.pos || tail.is_empty() || tail.starts_with(['(', ',', ';'])
    }

    pub fn keys(&mut self, ordered: bool) -> Option<Vec<&'a str>> {
        self.punctuation('(').then_some(())?;
        let mut keys = Vec::new();
        loop {
            let token = if ordered { self.identifier_name()? } else { self.identifier()? };
            keys.push(token.text);
            if ordered && !self.keyword("ASC") {
                self.keyword("DESC");
            }
            if !self.punctuation(',') {
                return self.punctuation(')').then_some(keys);
            }
        }
    }

    pub fn unsigned_integer(&mut self) -> Option<()> {
        self.take(|source| {
            let len = source.bytes().take_while(u8::is_ascii_digit).count();
            (len > 0).then(|| &source[..len])
        })
        .map(|_| ())
    }

    pub fn finish(&mut self) -> Option<(bool, usize)> {
        let terminated = self.punctuation(';');
        let comments = self.comments;
        self.trivia()?;
        (self.pos == self.source.len()).then_some((terminated, comments))
    }
}
