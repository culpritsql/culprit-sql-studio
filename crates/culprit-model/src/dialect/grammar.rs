//! Identifier quoting and SQL grammar shared by plan and catalog consumers.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::i18n::Message;

use super::maintenance_kind::MaintenanceKind;

/// The SQL grammar a server speaks, independently of its storage engine and measurements.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(transparent)]
// The roster owns this declaration. Keep the type reference free of an automatic export test.
#[ts(type = "SqlSyntax")]
pub struct SqlSyntax(std::borrow::Cow<'static, str>);

impl SqlSyntax {
    pub const fn from_static(tag: &'static str) -> Self {
        Self(std::borrow::Cow::Borrowed(tag))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The native syntax that hands an updated counter value back to the caller.
#[derive(Clone, Copy)]
pub enum CounterReturn {
    Projection { clause: &'static str, updated_row: Option<&'static str>, add_assignment: bool },
    Function(&'static str),
}

pub struct GrammarProfile {
    /// Optional client directives accepted in scripts alongside SQL statements.
    pub editor_batch_word: Option<&'static str>,
    pub editor_configuration_section: Option<&'static str>,
    pub strict_identifier_quote: IdentifierQuote,
    pub modes: &'static [SqlMode],
    pub default_double_quote: DoubleQuote,
    pub default_string_backslash_escapes: bool,
    pub ansi_quotes_sql_mode: bool,
    pub accept_bracket_identifiers: bool,
    pub accept_backtick_identifiers: bool,
    /// A double-quoted token in a name position is an identifier in every modeled mode; expression positions may still fall back to a string.
    pub unambiguous_double_quoted_identifiers: bool,
    pub backtick_identifier_backslash_escapes: bool,
    pub double_quoted_identifier_backslash_escapes: bool,
    pub reject_identifier_backslashes_for_catalog_lookup: bool,
    pub lowercase_bare_catalog_identifiers: bool,
    pub catalog_identifier_case_may_be_ambiguous: bool,
    pub statement_word_extra_continue: &'static [u8],
    pub predicate_case: PredicateCase,
    pub bare_predicate_keywords: &'static [&'static str],
    pub reserved_identifiers: &'static [&'static str],
    /// The engine's regular (unquoted) identifier rule: the only names rendered bare.
    pub regular_identifier: RegularIdentifier,
    pub dollar_quote: DollarQuote,
    /// Whether `AS $$...$$` starts an opaque routine body even when ordinary dollar quoting is disabled.
    pub as_dollar_routine_bodies: bool,
    /// Asymmetric quotes in ClickHouse 25.8.12.129's `src/Parsers/Lexer.cpp:55–76,437–453`.
    pub unicode_quotes: Option<UnicodeQuotes>,
    /// Prefixes that permit a parenthesized bind name suffix. See SQLite's `src/tokenize.c`, `CC_VARALPHA`.
    pub parenthesized_parameter_prefixes: &'static [u8],
    pub e_prefixed_string_escapes: bool,
    /// Accepted horizontal whitespace when a newline and another quote continue an escape string.
    /// Empty disables continuation. See PostgreSQL 18 and YSQL `src/backend/parser/scan.l`, `quotecontinue` and `xqs`.
    pub escape_string_continuation_space: &'static [u8],
    /// MySQL 8.4.8 `strings/sql_chars.cc:96,109–110` and MariaDB 11.4.10 `mysys/charset.c:91,109–110`
    /// start a comment at any hash. ClickHouse 25.8.12.129 `src/Parsers/Lexer.cpp:356–366` requires space or `!`.
    pub hash_line_comment: HashLineComment,
    /// Whether `//` opens a line comment. See ClickHouse 25.8.12.129 `src/Parsers/Lexer.cpp:320–329`.
    pub slash_line_comments: bool,
    /// A bare CR ends a line comment only under `CrOrLf`. See MySQL 8.4.8 `sql/sql_lex.cc:1752–1759`,
    /// MariaDB 11.4.10 `sql/sql_lex.cc:2260–2265`, and ClickHouse 25.8.12.129 `src/Parsers/Lexer.cpp:126–129`.
    pub line_comment_end: LineCommentEnd,
    pub read_dash_comment: DashCommentRule,
    pub span_dash_comment: DashCommentRule,
    pub nested_block_comments: bool,
    pub executable_comments: bool,
    pub unclosed_quote_after_separator_is_error: bool,
    pub fingerprint_named_parameters: &'static [u8],
    pub fingerprint_dollar_number_parameters: bool,
    pub fingerprint_fold_unary_sign: bool,
    pub fingerprint_interval_unit_prefix: Option<&'static str>,
    pub insert_format_has_raw_payload: bool,
    pub setting_text_literal: SettingTextLiteral,
    pub preview_limit: PreviewLimit,
    pub limit_offset_comma: bool,
    pub counter_return: Option<CounterReturn>,
    pub implicit_statement_boundary: Option<ImplicitStatementBoundary>,
    pub maintenance: Option<&'static MaintenanceGrammar>,
    /// Leading query/DML template statement verbs (uppercase ASCII) (S5).
    pub redact_template_leads: &'static [&'static str],
    /// Closed per-grammar modifier keywords allowed between `CREATE`/`ALTER`/`DROP` and a template DDL kind (S5).
    pub redact_ddl_modifiers: &'static [&'static str],
    /// Whether a leading `(@name type, ...)` parameter header is admitted before a template statement (S5).
    pub redact_parameter_header: bool,
    /// Closed per-grammar `EXPLAIN` option sequences admitted before a template statement (S5).
    pub redact_explain_forms: &'static [&'static [&'static str]],
    /// Closed option keywords permitted inside parenthesized `EXPLAIN (...)` (uppercase ASCII) (S5).
    pub redact_explain_paren_options: &'static [&'static str],
    /// Closed per-grammar table of known non-template statement leads (1- or 2-word uppercase sequences) (S5).
    pub redact_known_non_template_leads: &'static [&'static [&'static str]],
    /// Optional standalone batch-terminator line word (uppercase ASCII) resetting statement state (S6).
    pub redact_batch_terminator: Option<&'static str>,
    /// Words that start a new statement at paren depth 0 inside an active template statement (S6).
    pub redact_implicit_boundary_words: &'static [&'static str],
    /// Closed clause-level exceptions to `redact_implicit_boundary_words` (S6).
    pub redact_implicit_boundary_exceptions: &'static [ImplicitBoundaryException],
    /// Cut clauses inside template statements (S7): keyword sequence, `(` requirement, and paren-depth rule.
    pub redact_cut_clauses: &'static [RedactCutClause],
    /// External relation functions matched as `name (` at any depth (lowercase ASCII; trailing `*` matches prefix) (S7).
    pub redact_external_relation_functions: &'static [&'static str],
    /// Declared parameter-marker forms kept by redaction (`"?"`, `"$N"`, `"@name"`, `":name"`) (S4).
    pub redact_parameter_markers: &'static [&'static str],
    /// Declared pattern operators directly preceding a single-quoted literal whose `%` wildcard shape is kept (S2).
    pub redact_pattern_operators: &'static [&'static str],
    /// Whether a two-part relation name leads with a database rather than a schema (N2).
    pub two_part_relation_leads_with_database: bool,
    /// Fixed built-in leading qualifiers always kept under N2 (lowercase ASCII).
    pub redact_two_part_builtin_qualifiers: &'static [&'static str],
    /// Optional statement-level recompile directive extracted as a typed boolean at ingress before cut clauses run.
    pub compilation_recheck_directive: Option<CompilationDirective>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedactCutClause {
    pub words: &'static [&'static str],
    pub requires_open_paren: bool,
    pub any_paren_depth: bool,
}

impl RedactCutClause {
    pub const fn depth_zero(words: &'static [&'static str]) -> Self {
        Self { words, requires_open_paren: false, any_paren_depth: false }
    }

    pub const fn depth_zero_paren(words: &'static [&'static str]) -> Self {
        Self { words, requires_open_paren: true, any_paren_depth: false }
    }

    pub const fn any_depth(words: &'static [&'static str]) -> Self {
        Self { words, requires_open_paren: false, any_paren_depth: true }
    }

    pub const fn any_depth_paren(words: &'static [&'static str]) -> Self {
        Self { words, requires_open_paren: true, any_paren_depth: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImplicitBoundaryException {
    /// `SET` inside `UPDATE` or `MERGE ... THEN UPDATE` (once per update clause).
    SetAfterUpdate,
    /// Single-use `ALTER TABLE` action keyword exempt only when followed by one of `next` (uppercase ASCII).
    AlterTableActionBefore { word: &'static str, next: &'static [&'static str] },
    /// Single-use `ALTER TABLE` action keyword exempt unless followed by one of `forbidden_next` (uppercase ASCII).
    AlterTableActionUnlessNext { word: &'static str, forbidden_next: &'static [&'static str] },
    /// `IF` immediately after `DROP <template-ddl-kind>`.
    DropIf,
    /// `END` or `ELSE` inside an open `CASE` expression at parenthesis depth 0.
    CaseClause(&'static str),
    /// `word` immediately following any of `prev` (uppercase ASCII), e.g. `FETCH` after `ROW`/`ROWS`.
    AfterPreviousWord { word: &'static str, prev: &'static [&'static str] },
    /// `word` immediately followed by `(`, e.g. `WITH (NOLOCK)`.
    BeforeOpenParen(&'static str),
    /// `word` immediately followed by any of `next` (uppercase ASCII), e.g. `WITH TIES`/`CHECK`/`GRANT`, `MERGE JOIN`.
    BeforeNextWord { word: &'static str, next: &'static [&'static str] },
    /// `SELECT` immediately after `UNION`/`EXCEPT`/`INTERSECT` (with optional `ALL`).
    SelectAfterSetOp,
    /// `word` as the main verb following a `WITH` CTE definition (`SELECT`/`INSERT`/`UPDATE`/`DELETE`/`MERGE`).
    CteMainVerb(&'static str),
    /// `SELECT` as the source query of `INSERT`.
    InsertSourceSelect,
    /// `SELECT` after `AS` in `CREATE VIEW`.
    CreateViewAsSelect,
    /// `word` after `THEN` in `MERGE` (`INSERT`/`UPDATE`/`DELETE`).
    MergeThenAction(&'static str),
    /// `word` after `ON` in `ALTER TABLE` (`DELETE`/`UPDATE`).
    AlterTableOnAction(&'static str),
}

/// ASCII characters an engine admits at one position of a regular (unquoted) identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifierChars {
    pub letters: bool,
    pub digits: bool,
    /// Further ASCII bytes admitted at this position (`_`, `$`, `@`, `#`).
    pub extra: &'static [u8],
}

impl IdentifierChars {
    fn admits(self, c: char) -> bool {
        c.is_ascii()
            && ((self.letters && c.is_ascii_alphabetic())
                || (self.digits && c.is_ascii_digit())
                || self.extra.contains(&(c as u8)))
    }
}

/// An engine's declared regular-identifier grammar: what may start a bare name and what may follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegularIdentifier {
    pub start: IdentifierChars,
    pub rest: IdentifierChars,
}

impl RegularIdentifier {
    /// `[A-Za-z_][A-Za-z0-9_]*`: the narrowest common rule, for portable fixtures that model no engine.
    pub const ASCII_WORD: Self = Self {
        start: IdentifierChars { letters: true, digits: false, extra: b"_" },
        rest: IdentifierChars { letters: true, digits: true, extra: b"_" },
    };
}

pub enum IdentifierQuote {
    BracketDoubling,
    BacktickBackslash,
    BacktickDoubling,
    DoubleQuoteDoubling,
}
pub enum PredicateCase {
    Preserve,
    FoldAll,
    FoldOnlyUnqualified,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineCommentKind {
    Dash,
    Hash,
    Slash,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HashLineComment {
    Disabled,
    Always,
    SpaceOrBang,
}

impl HashLineComment {
    /// A hash starts a new token, either a comment or punctuation rejected by the server.
    pub fn ends_word(self) -> bool {
        self != Self::Disabled
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LineCommentEnd {
    CrOrLf,
    Lf,
}

#[derive(Clone, Copy)]
pub enum DashCommentRule {
    Always,
    AsciiSpaceOrControlOrEof,
    UnicodeWhitespaceOrEof,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DollarQuote {
    Disabled,
    /// PostgreSQL identifier tags, with a matching closer required once the tag opens.
    IdentifierTag,
    /// ClickHouse 25.8.12.129 `src/Parsers/Lexer.cpp:458–489`: ASCII word bytes, including an initial digit.
    /// Culprit still declines an opener with no closer, keeping the previous conservative admission.
    AsciiWordTag,
}

pub struct UnicodeQuotes {
    pub string: (char, char),
    pub identifier: (char, char),
}

impl GrammarProfile {
    pub fn starts_unicode_quote(&self, tail: &str) -> bool {
        self.unicode_quotes.as_ref().is_some_and(|q| tail.starts_with([q.string.0, q.identifier.0]))
    }

    /// Relative byte range for an asymmetric quote, including both delimiters when closed.
    pub fn unicode_quote(&self, tail: &str) -> Option<(DoubleQuote, usize, bool)> {
        let quotes = self.unicode_quotes.as_ref()?;
        let (kind, (open, close)) = if tail.starts_with(quotes.string.0) {
            (DoubleQuote::String, quotes.string)
        } else if tail.starts_with(quotes.identifier.0) {
            (DoubleQuote::Identifier, quotes.identifier)
        } else {
            return None;
        };
        // The first closing character ends the token. Neither doubling nor a backslash extends it.
        Some(match tail[open.len_utf8()..].find(close) {
            Some(offset) => (kind, open.len_utf8() + offset + close.len_utf8(), true),
            None => (kind, tail.len(), false),
        })
    }

    pub fn dollar_quote_tag<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        if !bytes.starts_with(b"$") {
            return None;
        }
        match self.dollar_quote {
            DollarQuote::Disabled => None,
            DollarQuote::IdentifierTag => super::lexical::dollar_tag(bytes, 0),
            DollarQuote::AsciiWordTag => {
                let tag_end = bytes.iter().skip(1).take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count() + 1;
                (bytes.get(tag_end) == Some(&b'$')).then(|| &bytes[..=tag_end])
            }
        }
    }

    /// Relative byte offset of the next quote in a continued escape string.
    pub fn escape_string_continuation(&self, tail: &str) -> Option<usize> {
        if self.escape_string_continuation_space.is_empty() {
            return None;
        }
        let mut i = 0;
        let mut newline = false;
        while let Some(&b) = tail.as_bytes().get(i) {
            match b {
                b'\r' | b'\n' => {
                    newline = true;
                    i += 1;
                }
                b if self.escape_string_continuation_space.contains(&b) => i += 1,
                b'-' if let Some((LineCommentKind::Dash, len)) =
                    self.line_comment(&tail[i..], self.read_dash_comment) =>
                {
                    i += len;
                }
                b'\'' if newline => return Some(i),
                _ => return None,
            }
        }
        None
    }

    /// An extended parameter's parenthesized suffix is part of the name, including comment-like bytes.
    /// Ordinary parameters keep their existing tokenization.
    pub fn parenthesized_parameter_end(&self, bytes: &[u8]) -> Option<usize> {
        if self.parenthesized_parameter_prefixes.is_empty()
            || !bytes.first().is_some_and(|b| self.parenthesized_parameter_prefixes.contains(b))
        {
            return None;
        }
        let mut i = 1;
        let mut has_name = false;
        while let Some(&b) = bytes.get(i) {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | 0x80..=0xff) {
                i += 1;
                has_name = true;
            } else if bytes[i..].starts_with(b"::") {
                i += 2;
            } else {
                break;
            }
        }
        if !has_name || bytes.get(i) != Some(&b'(') {
            return None;
        }
        let end = bytes[i + 1..].iter().position(|b| b.is_ascii_whitespace() || matches!(b, b')' | 0 | 0x0b))? + i + 1;
        (bytes[end] == b')').then_some(end + 1)
    }

    /// Closing delimiter byte when `open` opens an identifier quote under this grammar's default quoting rules.
    pub fn plan_identifier_delimiter_close(&self, open: u8) -> Option<u8> {
        match open {
            b'[' if self.accept_bracket_identifiers => Some(b']'),
            b'`' if self.accept_backtick_identifiers => Some(b'`'),
            b'"' if matches!(self.default_double_quote, DoubleQuote::Identifier)
                || self.unambiguous_double_quoted_identifiers =>
            {
                Some(b'"')
            }
            _ => None,
        }
    }

    /// Whether an ASCII byte outside letters, digits and `_` can appear inside an unquoted identifier in this grammar.
    pub fn unquoted_identifier_extra_byte(&self, byte: u8) -> bool {
        byte == b'$' || self.statement_word_extra_continue.contains(&byte)
    }
}

pub enum SettingTextLiteral {
    DoubledQuote,
    EscapedBackslash,
    EscapePrefixRejectNul,
    HexOnUnsafeBytes,
    UnicodePrefix,
}
pub enum PreviewLimit {
    Top,
    TrailingLimit,
}

/// How backslashes behave inside quoted text. MySQL and Postgres both have a server setting that flips this
/// (NO_BACKSLASH_ESCAPES, standard_conforming_strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backslash {
    Escapes,
    Literal,
}

/// What `"…"` is. MySQL's ANSI_QUOTES and SQL Server's QUOTED_IDENTIFIER flip it between a string and a name,
/// independently of the backslash setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoubleQuote {
    String,
    Identifier,
}

/// One combination of the server settings that change how text is lexed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlMode {
    pub backslash: Backslash,
    pub double_quote: DoubleQuote,
}

pub struct ImplicitStatementBoundary {
    pub second_statement: for<'a> fn(&[SqlToken<'a>]) -> Option<&'a str>,
    pub error_hint: fn(&str) -> Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlToken<'a> {
    Word(&'a str),
    /// A quoted identifier's raw text between its delimiters (`"name"`, `[name]`, `` `name` ``). The server treats it
    /// like a word (it can name a function), so the read check must see it.
    Quoted(&'a str, u8),
    /// A delimited name with a known boundary whose value we do not decode.
    OpaqueIdentifier(&'a str),
    Semicolon(usize),
    Punct(char),
}

pub struct MaintenanceGrammar {
    pub classify_non_create: for<'a> fn(&[SqlToken<'a>]) -> crate::Result<Option<MaintenanceKind>>,
    pub create_index: Option<CreateIndexGrammar>,
}

pub struct CreateIndexGrammar {
    pub modifiers: &'static [&'static str],
    pub or_replace: bool,
    pub concurrently: bool,
    pub if_not_exists: bool,
    pub omitted_name: bool,
    pub using_before_on: bool,
    pub only_after_on: bool,
}

pub struct ReadSafetyProfile {
    pub mutating_function: fn(&str) -> bool,
    pub read_starts: &'static [&'static str],
    pub side_effect_functions: &'static [&'static str],
    pub side_effect_family: fn(&str) -> bool,
    pub deny_advisory_function_names: bool,
    pub deny_explain_pragma: bool,
    pub deny_next_value_for: bool,
}

pub struct CompilationDirective {
    pub clause: &'static str,
    pub word: &'static str,
}

impl DashCommentRule {
    pub fn accepts(self, following: &str) -> bool {
        match self {
            Self::Always => true,
            Self::AsciiSpaceOrControlOrEof => following.as_bytes().first().is_none_or(|b| *b <= b' '),
            Self::UnicodeWhitespaceOrEof => following.chars().next().is_none_or(char::is_whitespace),
        }
    }
}

impl GrammarProfile {
    /// A line comment at the start of `text`, with its byte end excluding the line terminator.
    pub fn line_comment(&self, text: &str, dash: DashCommentRule) -> Option<(LineCommentKind, usize)> {
        let kind = if text.strip_prefix("--").is_some_and(|tail| dash.accepts(tail)) {
            LineCommentKind::Dash
        } else if text.strip_prefix('#').is_some_and(|tail| match self.hash_line_comment {
            HashLineComment::Disabled => false,
            HashLineComment::Always => true,
            HashLineComment::SpaceOrBang => tail.starts_with([' ', '!']),
        }) {
            LineCommentKind::Hash
        } else if self.slash_line_comments && text.starts_with("//") {
            LineCommentKind::Slash
        } else {
            return None;
        };
        Some((kind, self.line_comment_body_end(text)))
    }

    pub fn line_comment_body_end(&self, text: &str) -> usize {
        let end = match self.line_comment_end {
            LineCommentEnd::CrOrLf => text.find(['\r', '\n']),
            LineCommentEnd::Lf => text.find('\n'),
        };
        let Some(end) = end else { return text.len() };
        // Keep CRLF together as trivia so redaction preserves both bytes.
        if text.as_bytes()[end] == b'\n' && text[..end].ends_with('\r') { end - 1 } else { end }
    }

    /// Whether `name` may be rendered bare: the shared content predicate holds, every character fits this
    /// grammar's declared regular-identifier start and continue sets, it does not read as a number (a
    /// digit-leading name with no letter), and it is not a reserved word of this grammar. Everything else is
    /// rendered through [`Self::quote_strict`].
    pub fn is_regular_identifier(&self, name: &str) -> bool {
        let rule = self.regular_identifier;
        let mut chars = name.chars();
        is_valid_quoted_identifier_content(name)
            && chars.next().is_some_and(|c| rule.start.admits(c))
            && chars.all(|c| rule.rest.admits(c))
            && !reads_as_number(name)
            && !self.is_reserved_identifier(name)
    }

    /// A single decoded name for text output: bare when [`Self::is_regular_identifier`], otherwise
    /// [`Self::quote_strict`].
    pub fn render_identifier(&self, name: &str) -> Result<String, EmptyIdentifier> {
        if self.is_regular_identifier(name) { Ok(name.to_owned()) } else { self.quote_strict(name) }
    }

    pub fn quote_strict(&self, name: &str) -> Result<String, EmptyIdentifier> {
        let name = refuse_empty(name)?;
        Ok(match self.strict_identifier_quote {
            IdentifierQuote::BracketDoubling => format!("[{}]", name.replace(']', "]]")),
            IdentifierQuote::BacktickBackslash => format!("`{}`", name.replace('\\', "\\\\").replace('`', "\\`")),
            IdentifierQuote::BacktickDoubling => format!("`{}`", name.replace('`', "``")),
            IdentifierQuote::DoubleQuoteDoubling => format!("\"{}\"", name.replace('"', "\"\"")),
        })
    }

    /// Decode one closed identifier token under this grammar's quoting and escaping rules.
    /// Its decoded body must satisfy [`is_valid_quoted_identifier_content`].
    pub fn is_valid_quoted_identifier_token(&self, token: &str) -> bool {
        if let Some((open, close)) = self.unicode_quotes.as_ref().map(|quotes| quotes.identifier)
            && let Some(body) = token.strip_prefix(open).and_then(|text| text.strip_suffix(close))
        {
            // The first closer ends a Unicode token. Doubling does not escape it.
            return is_valid_quoted_identifier_content(body) && !body.contains(close);
        }
        let Some((open, close, backslash_escapes)) = (match token.as_bytes().first() {
            Some(b'"') => Some(('"', '"', self.double_quoted_identifier_backslash_escapes)),
            Some(b'`') if self.accept_backtick_identifiers => {
                Some(('`', '`', self.backtick_identifier_backslash_escapes))
            }
            Some(b'[') if self.accept_bracket_identifiers => Some(('[', ']', false)),
            _ => None,
        }) else {
            return false;
        };
        let Some(body) = token.strip_prefix(open).and_then(|s| s.strip_suffix(close)) else {
            return false;
        };
        if body.is_empty() || body.len() > MAX_IDENTIFIER_COMPONENT_BYTES * 2 {
            return false;
        }
        let mut decoded = String::with_capacity(body.len());
        let mut chars = body.chars();
        while let Some(c) = chars.next() {
            if backslash_escapes && c == '\\' {
                let Some(escaped) = chars.next() else {
                    return false;
                };
                decoded.push(escaped);
            } else if c == close {
                if chars.next() != Some(close) {
                    return false;
                }
                decoded.push(close);
            } else {
                decoded.push(c);
            }
            if decoded.len() > MAX_IDENTIFIER_COMPONENT_BYTES {
                return false;
            }
        }
        is_valid_quoted_identifier_content(&decoded)
    }

    pub fn folds_bare_predicate_identifiers(&self, qualified: bool) -> bool {
        match self.predicate_case {
            PredicateCase::Preserve => false,
            PredicateCase::FoldAll => true,
            PredicateCase::FoldOnlyUnqualified => !qualified,
        }
    }

    pub fn is_reserved_identifier(&self, token: &str) -> bool {
        let reserved = self.reserved_identifiers;
        if reserved.is_empty() {
            return false;
        }
        if token.bytes().any(|byte| byte.is_ascii_uppercase()) {
            reserved.binary_search(&token.to_ascii_lowercase().as_str()).is_ok()
        } else {
            reserved.binary_search(&token).is_ok()
        }
    }
}

impl GrammarProfile {
    pub fn setting_literal(&self, value: &str) -> Option<String> {
        if matches!(self.setting_text_literal, SettingTextLiteral::EscapePrefixRejectNul) && value.contains('\0') {
            return None;
        }
        if is_unsigned_decimal(value) {
            return Some(value.to_owned());
        }
        if matches!(self.setting_text_literal, SettingTextLiteral::HexOnUnsafeBytes)
            && value.contains(['\\', '\0', '\u{1a}'])
        {
            // Hex text is independent of NO_BACKSLASH_ESCAPES and survives client NUL/EOF handling.
            let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
            return Some(format!("_utf8mb4 X'{hex}'"));
        }
        let quoted = value.replace('\'', "''");
        Some(match self.setting_text_literal {
            // E strings have the same meaning with either standard_conforming_strings setting.
            SettingTextLiteral::EscapePrefixRejectNul if value.contains('\\') => {
                format!("E'{}'", quoted.replace('\\', "\\\\"))
            }
            SettingTextLiteral::EscapedBackslash => format!("'{}'", quoted.replace('\\', "\\\\")),
            SettingTextLiteral::UnicodePrefix if !value.is_ascii() => format!("N'{quoted}'"),
            _ => format!("'{quoted}'"),
        })
    }
}

/// Maximum byte length of a single delimited or bare SQL identifier component across plan and
/// SQL scanner acceptance.
pub const MAX_IDENTIFIER_COMPONENT_BYTES: usize = 128;

/// True iff `c` is a Unicode Format (`Cf`) character (BiDi overrides/isolates, zero-width
/// spaces/joiners, soft hyphen, BOM, tag characters, etc.).
pub fn is_unicode_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// True iff `c` is forbidden inside any accepted SQL identifier component: Unicode control (`Cc`),
/// format (`Cf`), or line/paragraph separators (`Zl`/`Zp`: U+2028, U+2029).
pub fn is_forbidden_identifier_char(c: char) -> bool {
    c.is_control() || is_unicode_format_char(c) || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Shared Class-1 acceptance predicate for the decoded content of a delimited SQL identifier
/// component (and single-part plan identifier): non-empty, at most
/// [`MAX_IDENTIFIER_COMPONENT_BYTES`] bytes, and free of Unicode `Cc`, `Cf`, `U+2028`, and
/// `U+2029` characters.
pub fn is_valid_quoted_identifier_content(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= MAX_IDENTIFIER_COMPONENT_BYTES && !raw.chars().any(is_forbidden_identifier_char)
}

/// Whether a bare name would be read as a numeric literal: it starts with an ASCII digit and either holds no
/// ASCII letter (`123`, `1_000`, `1.5`), or is a hex (`0x1F`), binary (`0b101`) or exponent (`1e10`, `1.5e-3`,
/// `2E+4`) literal. Such a name is never rendered bare, whatever an engine's identifier sets admit.
fn reads_as_number(name: &str) -> bool {
    let bytes = name.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    if !bytes.iter().any(u8::is_ascii_alphabetic) {
        return true;
    }
    let all = |run: &[u8], admit: fn(&u8) -> bool| !run.is_empty() && run.iter().all(admit);
    match bytes {
        [b'0', b'x' | b'X', hex @ ..] if all(hex, u8::is_ascii_hexdigit) => return true,
        [b'0', b'b' | b'B', bits @ ..] if all(bits, |b| matches!(b, b'0' | b'1')) => return true,
        _ => {}
    }
    let Some(at) = bytes.iter().position(|b| matches!(b, b'e' | b'E')) else { return false };
    let (whole, fraction) = match bytes[..at].iter().position(|&b| b == b'.') {
        Some(dot) => (&bytes[..dot], &bytes[dot + 1..at]),
        None => (&bytes[..at], &[][..]),
    };
    let exponent = bytes[at + 1..].strip_prefix(b"+").or_else(|| bytes[at + 1..].strip_prefix(b"-"));
    all(whole, u8::is_ascii_digit)
        && fraction.iter().all(u8::is_ascii_digit)
        && all(exponent.unwrap_or(&bytes[at + 1..]), u8::is_ascii_digit)
}

fn is_unsigned_decimal(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    !(whole.is_empty() && fraction.is_empty()) && whole.bytes().chain(fraction.bytes()).all(|c| c.is_ascii_digit())
}

/// Whether an index can be built while the table stays writable, as far as the caller knows. SQL Server needs an
/// edition that has it; the other engines always can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Online {
    Yes,
    No,
    /// The edition isn't known (a plan seen without its server): say how, don't assume.
    Unknown,
}

/// An index to suggest. `target` is the table name as it should appear in SQL. Catalog
/// callers qualify it with [`Dialect::qualified`]. Lint callers supply the original target token.
/// `name` is rendered by the dialect. Catalog keys can carry a trailing " DESC", as `IndexStat::columns` writes it.
pub struct NewIndex<'a> {
    pub target: &'a str,
    pub unique: bool,
    pub name: &'a str,
    pub keys: &'a [String],
    pub include: &'a [String],
    /// The rows it keeps (a filtered or partial index), written as the engine keeps filters.
    pub filter: Option<&'a str>,
    pub online: Online,
}

/// Index keys from catalog statistics or from the original DDL.
#[derive(Clone, Copy)]
pub enum IndexKeys<'a> {
    Catalog,
    Statement { keys: &'a [&'a str], table_schema: &'a str },
}

/// An identifier with no characters. Quoters refuse it instead of emitting an empty quoted name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyIdentifier;

fn refuse_empty(name: &str) -> Result<&str, EmptyIdentifier> {
    if name.is_empty() { Err(EmptyIdentifier) } else { Ok(name) }
}

/// Replace generated unnamed primary-key constraint tokens in `text` with `primary_key_label` according to `dialect`.
pub fn humanize_generated_constraints_with_dialect(
    dialect: &dyn Dialect,
    text: &str,
    primary_key_label: &str,
) -> String {
    text.split_inclusive(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map(|part| {
            let word = part.trim_end_matches(|c: char| !(c.is_alphanumeric() || c == '_'));
            let rest = &part[word.len()..];
            if dialect.is_generated_primary_key_name(word) {
                format!("{primary_key_label}{rest}")
            } else {
                part.to_owned()
            }
        })
        .collect()
}

pub trait Dialect: Send + Sync {
    /// A name quoted for a script, with its closing delimiter doubled so a name can never end the quoting early.
    /// An empty name is refused.
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier>;

    /// Quote an event-session identifier. Defaults to [`Dialect::quote`].
    fn quote_event_session(&self, ident: &str) -> crate::Result<String> {
        self.quote(ident).map_err(|_| crate::invalid_source())
    }

    /// Names joined with dots, each quoted: `[dbo].[orders]`, `public.orders`. An empty part is refused.
    fn qualified(&self, parts: &[&str]) -> Result<String, EmptyIdentifier> {
        let mut quoted = Vec::with_capacity(parts.len());
        for part in parts {
            quoted.push(self.quote(part)?);
        }
        Ok(quoted.join("."))
    }

    /// `CREATE INDEX`, built without blocking writes where the engine (and, for SQL Server, the edition) can; `None`
    /// when the engine does not build conventional secondary B-tree indexes via `CREATE INDEX` (e.g. ClickHouse).
    fn create_index(&self, index: &NewIndex) -> Option<String> {
        self.create_index_with_keys(index, IndexKeys::Catalog)
    }

    /// Build an index using the selected source's column spelling.
    fn create_index_with_keys(&self, _index: &NewIndex, _keys: IndexKeys<'_>) -> Option<String> {
        None
    }

    /// Non-blocking index syntax for this table dialect. Special table kinds opt in explicitly.
    fn online_index_ddl(&self) -> crate::OnlineIndexDdlKind {
        crate::OnlineIndexDdlKind::None
    }

    /// `DROP INDEX`, without blocking where the engine can.
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String;

    /// Rewrite a table-local drop using exactly the table and index tokens from the statement.
    fn drop_index_from_tokens(&self, _table: &str, _index: &str) -> Option<String> {
        None
    }

    /// Recompute a table's optimizer statistics, with the engine's defaults (`target` already qualified); `None` when
    /// the engine has no table-level statistics refresh statement.
    fn refresh_statistics(&self, target: &str) -> Option<String>;

    /// End another session (rolling its transaction back), by the id the engine shows for it; `None` when the engine
    /// has no sessions to end or the target session id lacks required node/generation qualification.
    fn end_session(&self, session: &str) -> Option<String>;

    /// Whether this engine's plan expressions append a trailing `as <alias>.<column>` suffix to physical column
    /// references (e.g. Showplan).
    fn plan_column_reference_alias_suffix(&self) -> bool {
        false
    }

    /// Typed product-generated `CREATE INDEX` advice (never passes through the statement redactor).
    fn create_index_advice(&self, _index: &crate::NewIndexSpec<'_>) -> Option<crate::AdviceSql> {
        None
    }

    /// Typed product-generated `DROP INDEX` advice.
    fn drop_index_advice(&self, _schema: &str, _table: &str, _index: &str) -> Option<crate::AdviceSql> {
        None
    }

    /// Whether `name` is an engine-generated unnamed primary-key constraint identifier (e.g. SQL Server `PK__<table>__<hex>`).
    fn is_generated_primary_key_name(&self, _name: &str) -> bool {
        false
    }

    /// Typed product-generated statistics refresh advice (`ANALYZE`, `UPDATE STATISTICS`, `ANALYZE TABLE`).
    fn refresh_statistics_advice(&self, _target: crate::AdviceRelation<'_>) -> Option<crate::AdviceSql> {
        None
    }

    /// Typed product-generated session termination advice (`KILL`, `pg_terminate_backend`, `KILL QUERY`).
    fn end_session_advice(&self, _session: &str) -> Option<crate::AdviceSql> {
        None
    }

    /// Closed static set of product-authored SQL fragments owned by this engine.
    fn advice_fragments(&self) -> crate::AdviceFragmentSet {
        crate::AdviceFragmentSet::EMPTY
    }

    /// Engine-owned punctuation and structural SQL fragments for portable advice builders.
    fn advice_syntax(&self) -> Option<&'static crate::AdviceSyntax> {
        None
    }
}

pub fn strip_asc_desc(column: &str) -> (&str, bool) {
    let trimmed = column.trim_end();
    if let Some(prefix) = trimmed.strip_suffix(" DESC").or_else(|| trimmed.strip_suffix(" desc")).or_else(|| {
        let upper = trimmed.to_ascii_uppercase();
        upper.ends_with(" DESC").then(|| &trimmed[..trimmed.len() - 5])
    }) {
        (prefix.trim_end(), true)
    } else if let Some(prefix) = trimmed.strip_suffix(" ASC").or_else(|| trimmed.strip_suffix(" asc")).or_else(|| {
        let upper = trimmed.to_ascii_uppercase();
        upper.ends_with(" ASC").then(|| &trimmed[..trimmed.len() - 4])
    }) {
        (prefix.trim_end(), false)
    } else {
        (trimmed, false)
    }
}

pub fn strip_direction(column: &str) -> &str {
    column.strip_suffix(" DESC").unwrap_or(column)
}

/// The included columns that aren't keys already, quoted.
pub fn included(d: &dyn Dialect, index: &NewIndex) -> Result<Vec<String>, EmptyIdentifier> {
    index.include.iter().filter(|c| !index.keys.iter().any(|k| k.eq_ignore_ascii_case(c))).map(|c| d.quote(c)).collect()
}

impl IndexKeys<'_> {
    pub fn render(self, dialect: &dyn Dialect, index: &NewIndex, force_order: bool) -> Result<String, EmptyIdentifier> {
        let asc = if force_order { " ASC" } else { "" };
        let parts = match self {
            Self::Catalog => {
                let mut parts = Vec::with_capacity(index.keys.len());
                for key in index.keys {
                    let name = strip_direction(key);
                    let descending =
                        if force_order { key.to_ascii_uppercase().ends_with(" DESC") } else { name.len() != key.len() };
                    let direction = if descending { " DESC" } else { asc };
                    parts.push(format!("{}{direction}", dialect.quote(name)?));
                }
                parts
            }
            Self::Statement { keys, .. } => keys.iter().map(|token| format!("{token}{asc}")).collect(),
        };
        Ok(parts.join(", "))
    }
}

pub fn unique(index: &NewIndex) -> &'static str {
    if index.unique { "UNIQUE " } else { "" }
}
