//! Recognize the complete source shapes eligible for lint edits. The diagnostic tokenizer
//! remains independent so an unsupported shape can still produce its usual finding.

use std::ops::Range;

use culprit_core::engines::OnlineIndexDdlKind;
use culprit_core::sql::{LexError, block_comment_end, statement_spans};
use culprit_core::{
    Profile,
    dialect::{GrammarProfile, HashLineComment},
};

use super::lex::StatementSpan;

pub(super) fn confirmed_statement_spans(sql: &str, grammar: &GrammarProfile) -> Vec<Range<usize>> {
    // Keep rewrite eligibility unchanged on scripts with bare CR, independent of diagnostic boundaries.
    if sql.match_indices('\r').any(|(offset, _)| sql.as_bytes().get(offset + 1) != Some(&b'\n')) {
        return Vec::new();
    }
    let readings = statement_spans(sql, grammar);
    let untrusted = if grammar.hash_line_comment == HashLineComment::SpaceOrBang {
        unrecognized_hash(sql, grammar, &readings)
    } else {
        None
    };
    let mut readings = readings.into_iter();
    let mut confirmed = readings.next().unwrap_or_default();
    let remaining = readings.as_slice();
    confirmed.retain(|span| {
        untrusted.is_none_or(|offset| span.end <= offset)
            && remaining.iter().all(|other| has_span(other, span.start, span.end))
    });
    confirmed
}

fn has_span(spans: &[Range<usize>], start: usize, end: usize) -> bool {
    spans.binary_search_by_key(&start, |span| span.start).is_ok_and(|at| spans[at].end == end)
}

fn unrecognized_hash(sql: &str, grammar: &GrammarProfile, readings: &[Vec<Range<usize>>]) -> Option<usize> {
    // An active hash that does not start a comment can be rejected by the server.
    // Ignore hashes inside quotes and comments when proving an editable prefix.
    sql.match_indices('#').find_map(|(offset, _)| {
        if grammar.line_comment(&sql[offset..], grammar.read_dash_comment).is_some() {
            return None;
        }
        readings
            .iter()
            .enumerate()
            .any(|(mode, spans)| {
                let Some(span) = spans.get(spans.partition_point(|span| span.end <= offset)) else { return false };
                if !span.contains(&offset) {
                    return false;
                }
                let prefix = &sql[span.start..=offset];
                statement_spans(prefix, grammar)[mode].last().is_some_and(|span| span.end == prefix.len())
            })
            .then_some(offset)
    })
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
pub(super) struct SourceName<'a> {
    pub text: &'a str,
    pub schema: Option<&'a str>,
    pub leaf: &'a str,
}

pub(super) enum Shape<'a> {
    Vacuum(SourceName<'a>),
    ReindexTable(SourceName<'a>),
    ReindexIndex(SourceName<'a>),
    DropIndex(SourceName<'a>),
    DropTableIndex { index: SourceName<'a>, table: SourceName<'a> },
    CreateIndex { table: SourceName<'a>, index_keyword_end: usize },
    AddColumn(SourceName<'a>),
    AddForeignKey { table: SourceName<'a>, keys: Vec<&'a str> },
}

pub(super) struct RewriteInput<'a> {
    pub alter_target: Option<SourceName<'a>>,
    pub accepted: Option<AcceptedStatement<'a>>,
}

pub(super) struct AcceptedStatement<'a> {
    pub shape: Shape<'a>,
    body_start: usize,
    body: &'a str,
    trailing: &'a str,
    leading: &'a str,
    terminated: bool,
}

impl AcceptedStatement<'_> {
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

impl<'a> RewriteInput<'a> {
    pub fn read_in(profile: &'a Profile, sql: &'a str, span: &StatementSpan, confirmed_spans: &[Range<usize>]) -> Self {
        if !has_span(confirmed_spans, span.start, span.end) {
            return Self { alter_target: None, accepted: None };
        }
        let original = &sql[span.segment_start..span.segment_end];
        let visible_start = span.start - span.segment_start;
        let visible_end = span.end - span.segment_start;
        let mut cursor = Cursor::new(profile, original);
        let Some(verb) = cursor.identifier() else { return Self { alter_target: None, accepted: None } };
        let start = verb.start;
        let leading_comments = cursor.comments;
        let mut alter_target = None;
        let shape = if verb.text.eq_ignore_ascii_case("ALTER") {
            if cursor.keyword("TABLE") {
                let if_exists = cursor.keywords(&["IF", "EXISTS"]);
                let only = cursor.keyword("ONLY");
                alter_target = cursor.name();
                alter_target.filter(|_| !if_exists && !only).and_then(|table| cursor.alter_action(table))
            } else {
                None
            }
        } else if verb.text.eq_ignore_ascii_case("CREATE") {
            cursor.create_index()
        } else if verb.text.eq_ignore_ascii_case("DROP") {
            cursor.drop_index()
        } else if verb.text.eq_ignore_ascii_case("REINDEX") {
            cursor.reindex()
        } else if verb.text.eq_ignore_ascii_case("VACUUM") {
            cursor.vacuum()
        } else {
            None
        };
        let end = cursor.pos;
        let accepted = shape.and_then(|shape| {
            let restructures = matches!(
                shape,
                Shape::Vacuum(_)
                    | Shape::ReindexTable(_)
                    | Shape::ReindexIndex(_)
                    | Shape::DropIndex(_)
                    | Shape::DropTableIndex { .. }
            );
            if start < visible_start || end > visible_end {
                return None;
            }
            let (terminated, comments) = cursor.finish()?;
            if restructures && comments != leading_comments {
                return None;
            }
            Some(AcceptedStatement {
                shape,
                body_start: start,
                leading: &original[visible_start..start],
                body: &original[start..end],
                trailing: &original[end..visible_end],
                terminated,
            })
        });
        Self { alter_target, accepted }
    }
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    start: usize,
}

#[derive(Clone, Copy)]
struct Cursor<'a> {
    profile: &'a Profile,
    source: &'a str,
    pos: usize,
    comments: usize,
}

impl<'a> Cursor<'a> {
    fn new(profile: &'a Profile, source: &'a str) -> Self {
        Self { profile, source, pos: 0, comments: 0 }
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

    fn take(&mut self, read: impl FnOnce(&'a str) -> Option<&'a str>) -> Option<Token<'a>> {
        let mut test = *self;
        test.trivia()?;
        let start = test.pos;
        let text = read(&test.source[start..])?;
        test.pos += text.len();
        *self = test;
        Some(Token { text, start })
    }

    fn keyword(&mut self, word: &str) -> bool {
        let grammar = self.profile.grammar();
        self.take(|source| {
            culprit_core::dialect::statement_identifier_prefix_for_grammar(grammar, source)
                .filter(|token| token.eq_ignore_ascii_case(word))
        })
        .is_some()
    }

    fn keywords(&mut self, words: &[&str]) -> bool {
        let mut test = *self;
        if words.iter().all(|word| test.keyword(word)) {
            *self = test;
            true
        } else {
            false
        }
    }

    fn punctuation(&mut self, ch: char) -> bool {
        self.take(|source| source.starts_with(ch).then(|| &source[..ch.len_utf8()])).is_some()
    }

    fn identifier(&mut self) -> Option<Token<'a>> {
        let grammar = self.profile.grammar();
        self.take(|source| culprit_core::dialect::statement_identifier_prefix_for_grammar(grammar, source))
    }

    fn identifier_name(&mut self) -> Option<Token<'a>> {
        self.identifier().filter(|token| !self.profile.is_reserved_identifier(token.text))
    }

    fn name(&mut self) -> Option<SourceName<'a>> {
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

    fn keys(&mut self, ordered: bool) -> Option<Vec<&'a str>> {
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

    fn create_index(&mut self) -> Option<Shape<'a>> {
        let online = self.profile.online_index_ddl();
        self.keyword("UNIQUE");
        if online == OnlineIndexDdlKind::MssqlOnlineOn && !self.keyword("CLUSTERED") {
            self.keyword("NONCLUSTERED");
        }
        self.keyword("INDEX").then_some(())?;
        let index_keyword_end = self.pos;
        if online == OnlineIndexDdlKind::PostgresConcurrently {
            self.keywords(&["IF", "NOT", "EXISTS"]);
        }
        self.identifier_name()?;
        self.keyword("ON").then_some(())?;
        if online == OnlineIndexDdlKind::PostgresConcurrently {
            self.keyword("ONLY");
        }
        let table = self.name()?;
        self.keys(true)?;
        Some(Shape::CreateIndex { table, index_keyword_end })
    }

    fn drop_index(&mut self) -> Option<Shape<'a>> {
        self.keyword("INDEX").then_some(())?;
        match self.profile.online_index_ddl() {
            OnlineIndexDdlKind::PostgresConcurrently => {
                self.keywords(&["IF", "EXISTS"]);
                self.name().map(Shape::DropIndex)
            }
            OnlineIndexDdlKind::MysqlInplaceLockNone => {
                let token = self.identifier_name()?.text;
                self.keyword("ON").then_some(())?;
                let index = SourceName { text: token, schema: None, leaf: token };
                Some(Shape::DropTableIndex { index, table: self.name()? })
            }
            _ => None,
        }
    }

    fn reindex(&mut self) -> Option<Shape<'a>> {
        if self.keyword("TABLE") {
            return self.name().map(Shape::ReindexTable);
        }
        self.keyword("INDEX").then_some(())?;
        self.name().map(Shape::ReindexIndex)
    }

    fn vacuum(&mut self) -> Option<Shape<'a>> {
        let parens = self.punctuation('(');
        self.keyword("FULL").then_some(())?;
        if !parens || self.punctuation(',') {
            let analyze = self.keyword("ANALYZE") || self.keyword("ANALYSE");
            if parens && !analyze {
                return None;
            }
        }
        if parens && !self.punctuation(')') {
            return None;
        }
        self.name().map(Shape::Vacuum)
    }

    fn alter_action(&mut self, table: SourceName<'a>) -> Option<Shape<'a>> {
        self.keyword("ADD").then_some(())?;
        let mut fk = *self;
        if fk.keyword("CONSTRAINT") {
            fk.identifier_name()?;
        }
        if fk.keywords(&["FOREIGN", "KEY"]) {
            let keys = fk.keys(false)?;
            fk.keyword("REFERENCES").then_some(())?;
            fk.name()?;
            let parent_keys = fk.keys(false)?;
            if parent_keys.iter().any(|key| self.profile.is_reserved_identifier(key)) {
                return None;
            }
            if self.profile.supports_vacuum_and_not_valid_constraints() {
                fk.keywords(&["NOT", "VALID"]);
            }
            *self = fk;
            return Some(Shape::AddForeignKey { table, keys });
        }

        if self.profile.online_index_ddl() != OnlineIndexDdlKind::MysqlInplaceLockNone {
            return None;
        }
        self.keyword("COLUMN");
        self.identifier_name()?;
        self.column_type()?;
        if !self.keywords(&["NOT", "NULL"]) {
            self.keyword("NULL");
        }
        Some(Shape::AddColumn(table))
    }

    fn column_type(&mut self) -> Option<()> {
        let kind = self.identifier()?.text.to_ascii_uppercase();
        if !matches!(
            kind.as_str(),
            "BIGINT"
                | "BINARY"
                | "BIT"
                | "BLOB"
                | "BOOL"
                | "BOOLEAN"
                | "CHAR"
                | "DATE"
                | "DATETIME"
                | "DECIMAL"
                | "DOUBLE"
                | "FLOAT"
                | "INT"
                | "INTEGER"
                | "JSON"
                | "MEDIUMINT"
                | "NUMERIC"
                | "REAL"
                | "SMALLINT"
                | "TEXT"
                | "TIME"
                | "TIMESTAMP"
                | "TINYINT"
                | "VARBINARY"
                | "VARCHAR"
        ) {
            return None;
        }
        if self.punctuation('(') {
            self.unsigned_integer()?;
            if self.punctuation(',') {
                self.unsigned_integer()?;
            }
            self.punctuation(')').then_some(())?;
        }
        Some(())
    }

    fn unsigned_integer(&mut self) -> Option<()> {
        self.take(|source| {
            let len = source.bytes().take_while(u8::is_ascii_digit).count();
            (len > 0).then(|| &source[..len])
        })
        .map(|_| ())
    }

    fn finish(&mut self) -> Option<(bool, usize)> {
        let terminated = self.punctuation(';');
        let comments = self.comments;
        self.trivia()?;
        (self.pos == self.source.len()).then_some((terminated, comments))
    }
}
