//! Lossless byte-span SQL scanner shared by `fingerprint` and `redact`, parameterized by [`GrammarProfile`] and [`DoubleQuote`].

mod parameters;
mod quotes;

use super::block_comment_end;
use crate::dialect::{
    Backslash, DoubleQuote, SqlMode,
    lexical::{dollar_quoted_end, dollar_tag, escape_string_end, quoted_end},
};
use crate::dialect::{DashCommentRule, DollarQuote, GrammarProfile, HashLineComment, LineCommentKind};

/// A redacted template can only be shortened between tokens of its admitted grammar.
pub fn template_prefix<'a>(template: &'a str, grammar: &GrammarProfile, max_chars: usize) -> &'a str {
    let Some((limit, _)) = template.char_indices().nth(max_chars) else { return template };
    let mut cut = 0;
    scan_spanned(template, ScanOptions::for_editor(grammar), |_, end, _| {
        if end > limit {
            return false;
        }
        cut = end;
        true
    });
    template[..cut].trim_end()
}

/// Shorten a projected statement only between complete SQL tokens. The marker counts toward the limit.
pub fn bounded_template(template: &str, policy: crate::disclosure::SqlDisclosure, max_chars: usize) -> String {
    bounded_template_for_grammar(template, policy.grammar(), max_chars)
}

/// Bound an already redacted statement using its owning grammar. Include the cut marker in the character budget.
pub fn bounded_template_for_grammar(template: &str, grammar: &GrammarProfile, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if template.chars().nth(max_chars).is_none() {
        return template.to_owned();
    }
    let complete = template_prefix(template, grammar, max_chars - 1);
    format!("{complete}…")
}

/// Collapse whitespace between SQL tokens for a one-line display. Never split a quoted name,
/// comment, literal or redaction placeholder. The cut marker counts toward the limit.
pub fn one_line_template(redacted: &str, grammar: &GrammarProfile, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let options = ScanOptions::for_redact(grammar, crate::sql::redact::double_quote_for(grammar, false));
    let mut flat = String::new();
    let mut flat_chars = 0usize;
    let mut cut = 0;
    let mut placeholder_end = 0;
    let mut truncated = false;
    let mut gap = false;
    let mut scanned = 0usize;
    scan_spanned(redacted, options, |start, end, span| {
        scanned = end;
        if matches!(span, RawSpan::Whitespace(_)) {
            gap = !flat.is_empty();
            return true;
        }
        let raw = &redacted[start..end];
        let width = usize::from(gap) + raw.chars().count();
        if width > max_chars - flat_chars {
            truncated = true;
            return false;
        }
        if gap {
            flat.push(' ');
            gap = false;
        }
        flat.push_str(raw);
        flat_chars += width;
        // Outside bracket-quoting dialects a placeholder spans several tokens.
        if redacted[start..].starts_with(crate::REDACTED_PLACEHOLDER) {
            placeholder_end = start + crate::REDACTED_PLACEHOLDER.len();
        }
        if flat_chars < max_chars && end >= placeholder_end {
            cut = flat.len();
        }
        // A newline closes a line comment. Flattening it would turn the following SQL into
        // part of the comment and a second disclosure would then discard that SQL.
        if matches!(span, RawSpan::LineComment { .. }) {
            if redacted[end..].trim().is_empty() {
                scanned = redacted.len();
            }
            return false;
        }
        true
    });
    if truncated || scanned != redacted.len() {
        flat.truncate(cut);
        if !flat.ends_with('…') {
            flat.push('…');
        }
    }
    flat
}

/// Maximum 1-based `$N` positional parameter index preserved verbatim in redact mode; larger values are treated as numbers.
const MAX_DOLLAR_PARAM_INDEX: u32 = 65_535;

#[derive(Clone, Copy)]
pub struct ScanOptions<'grammar> {
    grammar: &'grammar GrammarProfile,
    double_quote: DoubleQuote,
    /// Explicit backslash escape override for strict single-mode scanning.
    backslash_override: Option<Backslash>,
    /// Recognize prefixed strings in the lossless fingerprint reading.
    prefixed_strings: bool,
    /// Emit placeholders in fingerprint mode; keep markers verbatim in redaction mode.
    placeholders: bool,
    /// Archive text may have been recorded under a different quoting mode.
    archive_quotes: bool,
    /// Stop scanning at an exact contiguous run of N ASCII backticks (0 = disabled, used for Markdown code spans in prose).
    stop_at_backtick_run: usize,
    /// Enable strict redaction v2 tokenization (S1–S4, S8); disabled for fingerprinting and editor scanning.
    strict_redaction: bool,
}

impl<'grammar> ScanOptions<'grammar> {
    pub fn for_fingerprint(grammar: &'grammar GrammarProfile) -> Self {
        Self {
            grammar,
            double_quote: grammar.default_double_quote,
            backslash_override: None,
            prefixed_strings: true,
            placeholders: true,
            archive_quotes: true,
            stop_at_backtick_run: 0,
            strict_redaction: false,
        }
    }

    pub fn for_editor(grammar: &'grammar GrammarProfile) -> Self {
        Self { archive_quotes: false, ..Self::for_fingerprint(grammar) }
    }

    /// Inspect source text in one of the grammar's possible session modes.
    pub fn for_statement_mode(grammar: &'grammar GrammarProfile, mode: SqlMode) -> Self {
        Self { double_quote: mode.double_quote, backslash_override: Some(mode.backslash), ..Self::for_editor(grammar) }
    }

    pub fn for_redact(grammar: &'grammar GrammarProfile, double_quote: DoubleQuote) -> Self {
        Self {
            grammar,
            double_quote,
            backslash_override: None,
            prefixed_strings: false,
            placeholders: false,
            archive_quotes: true,
            stop_at_backtick_run: 0,
            strict_redaction: false,
        }
    }

    pub fn for_redact_mode(grammar: &'grammar GrammarProfile, mode: SqlMode) -> Self {
        Self {
            grammar,
            double_quote: mode.double_quote,
            backslash_override: Some(mode.backslash),
            prefixed_strings: false,
            placeholders: false,
            archive_quotes: false,
            stop_at_backtick_run: 0,
            strict_redaction: true,
        }
    }

    pub fn stop_at_backtick_run(self, count: usize) -> Self {
        Self { stop_at_backtick_run: count, ..self }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawSpan<'a> {
    Whitespace(&'a str),
    /// A line comment excluding its terminator.
    LineComment {
        raw: &'a str,
        kind: LineCommentKind,
    },
    /// Text kept opaque in archive presentation, with no SQL comment semantics.
    OpaqueText(&'a str),
    /// `/* ... */`, with nesting determined by the grammar.
    BlockComment {
        raw: &'a str,
        body: &'a str,
        closed: bool,
    },
    /// Single-quoted, prefixed (`N'...'`, `E'...'`), or string-mode double-quoted literal.
    StringLiteral {
        raw: &'a str,
        quote: char,
        body: &'a str,
        closed: bool,
    },
    /// Delimited identifier (`"..."`, `` `...` ``, `[...]`).
    QuotedIdentifier {
        raw: &'a str,
        open: char,
        close: char,
        body: &'a str,
        closed: bool,
    },
    /// Dollar-quoted string literal (`$$...$$` or `$tag$...$tag$`) on dialects that support them.
    DollarString {
        raw: &'a str,
        closed: bool,
    },
    /// Normalized placeholder in fingerprint mode (`?`, `?1`, `$1`, `:name`, `@name`, `$name`).
    Placeholder(&'a str),
    /// Parameter or session variable marker preserved verbatim in redact mode (`$1`, `@P1`, `@@ROWCOUNT`, `:name`).
    Marker(&'a str),
    /// Unquoted 8-4-4-4-12 UUID literal recognized in redact mode.
    Guid(&'a str),
    Number(&'a str),
    Word(&'a str),
    Semicolon,
    Punct(&'a str),
}

/// A closed comment can contain an apparent inner opener whose star also starts the closer.
pub fn has_apparent_inner_block_opener(raw: &str) -> bool {
    debug_assert!(raw.starts_with("/*") && raw.ends_with("*/"));
    raw[2..raw.len() - 1].contains("/*")
}

pub fn scan_spans<'a>(text: &'a str, options: ScanOptions<'_>, mut visit: impl FnMut(RawSpan<'a>) -> bool) {
    scan_spanned(text, options, |_, _, span| visit(span));
}

pub fn scan_spanned<'a>(
    text: &'a str,
    options: ScanOptions<'_>,
    mut visit: impl FnMut(usize, usize, RawSpan<'a>) -> bool,
) {
    let mut scanner = Scanner::new(text, options);
    while let Some((start, end, span)) = scanner.next_span() {
        if !visit(start, end, span) {
            break;
        }
    }
}

/// Pull-based lossless SQL span scanner with linear-time archive-quote resolution and deterministic step accounting.
pub(crate) struct Scanner<'a, 'grammar> {
    text: &'a str,
    options: ScanOptions<'grammar>,
    default_backslash: bool,
    offset: usize,
    prev_word_is_e: bool,
    stopped: bool,
    steps: usize,
}

impl<'a, 'grammar> Scanner<'a, 'grammar> {
    pub(crate) fn new(text: &'a str, options: ScanOptions<'grammar>) -> Self {
        let mut steps = 0usize;
        let default_backslash = match options.backslash_override {
            Some(Backslash::Escapes) => true,
            Some(Backslash::Literal) => false,
            None => {
                let default = options.grammar.default_string_backslash_escapes;
                if options.archive_quotes && text.as_bytes().contains(&b'\\') {
                    resolve_archive_backslash(
                        text,
                        options.grammar,
                        options.double_quote,
                        default,
                        options.stop_at_backtick_run,
                        &mut steps,
                    )
                } else {
                    default
                }
            }
        };
        Self { text, options, default_backslash, offset: 0, prev_word_is_e: false, stopped: false, steps }
    }

    #[cfg(test)]
    pub(crate) fn steps(&self) -> usize {
        self.steps
    }

    pub(crate) fn next_span(&mut self) -> Option<(usize, usize, RawSpan<'a>)> {
        if self.stopped {
            return None;
        }
        let start = self.offset;
        let first = self.tail().chars().next()?;
        let span = self.scan_one(first);
        let width = span.byte_len();
        debug_assert!(width > 0 && self.text.is_char_boundary(start + width));
        self.offset += width;
        self.steps = self.steps.saturating_add(width);
        self.stopped = first == '`' && width == self.options.stop_at_backtick_run && matches!(span, RawSpan::Punct(_));
        self.prev_word_is_e = match span {
            RawSpan::Whitespace(_) | RawSpan::Punct("::") => self.prev_word_is_e,
            RawSpan::Word(word) => word.eq_ignore_ascii_case("e"),
            RawSpan::QuotedIdentifier { open, body, .. } => open.is_ascii() && body.eq_ignore_ascii_case("e"),
            _ => false,
        };
        Some((start, self.offset, span))
    }

    fn tail(&self) -> &'a str {
        &self.text[self.offset..]
    }

    /// Recognizers inspect the current boundary without advancing it. Delimiters precede
    /// identifiers, dollar quotes precede parameter markers, and signs remain punctuation.
    fn scan_one(&self, first: char) -> RawSpan<'a> {
        let tail = self.tail();
        if first.is_whitespace() {
            return RawSpan::Whitespace(&tail[..tail.len() - tail.trim_start().len()]);
        }
        if first == '`'
            && let Some(run) = self.backtick_delimiter()
        {
            return run;
        }
        if let Some(span) =
            self.grammar_span(first).or_else(|| self.comment()).or_else(|| self.quoted()).or_else(|| self.parameter())
        {
            return span;
        }
        if !self.options.placeholders && !word_before(self.text, self.offset) && is_guid(tail) {
            return RawSpan::Guid(&tail[..36]);
        }
        if first.is_ascii_digit() || (first == '.' && tail.as_bytes().get(1).is_some_and(u8::is_ascii_digit)) {
            return RawSpan::Number(&tail[..number_end_bytes(tail.as_bytes(), 0)]);
        }
        let starts_word =
            if self.options.placeholders { self.word_character(first) } else { first.is_alphabetic() || first == '_' };
        if starts_word {
            let end = self.word_end(first.len_utf8(), self.options.archive_quotes || self.options.strict_redaction);
            return RawSpan::Word(&tail[..end]);
        }
        self.punctuation(first)
    }

    fn backtick_delimiter(&self) -> Option<RawSpan<'a>> {
        let stop = self.options.stop_at_backtick_run;
        if stop == 0 {
            return None;
        }
        let tail = self.tail();
        let width = backtick_run_end(tail.as_bytes(), 0);
        (width == stop || width > 1 || !self.options.grammar.accept_backtick_identifiers)
            .then(|| RawSpan::Punct(&tail[..width]))
    }

    fn comment(&self) -> Option<RawSpan<'a>> {
        let grammar = self.options.grammar;
        let tail = self.tail();
        let clip = |length| clip_at_backtick_run(&tail[..length], self.options.stop_at_backtick_run);
        if let Some((kind, length)) = grammar.line_comment(tail, grammar.span_dash_comment) {
            return Some(RawSpan::LineComment { raw: clip(length), kind });
        }
        if tail.starts_with('#') {
            // Preserve masking when the server rejects an unrecognized hash at this position.
            if !self.options.placeholders && grammar.hash_line_comment == HashLineComment::SpaceOrBang {
                return Some(RawSpan::OpaqueText(clip(grammar.line_comment_body_end(tail))));
            }
            // Only a leading hash can introduce an undeclared line comment. Keep the #> operator.
            if self.options.strict_redaction
                && grammar.hash_line_comment == HashLineComment::Disabled
                && hash_starts_a_line(self.text, self.offset)
                && !tail.starts_with("#>")
            {
                return Some(RawSpan::LineComment {
                    raw: clip(grammar.line_comment_body_end(tail)),
                    kind: LineCommentKind::Hash,
                });
            }
        }
        if !tail.starts_with("/*") {
            return None;
        }
        let (end, closed) =
            scan_block_comment_end(grammar, self.text, self.offset, self.default_backslash, self.options.double_quote);
        let raw = &self.text[self.offset..end];
        let body = &raw[2..raw.len() - if closed { 2 } else { 0 }];
        Some(RawSpan::BlockComment { raw, body, closed })
    }

    fn word_character(&self, ch: char) -> bool {
        ch.is_alphanumeric()
            || matches!(ch, '_' | '$')
            || (ch == '@' && !self.options.strict_redaction)
            || (ch == '#' && !self.options.grammar.hash_line_comment.ends_word())
    }

    fn word_end(&self, mut offset: usize, separate_dollar_quote: bool) -> usize {
        let tail = self.tail();
        let grammar = self.options.grammar;
        while let Some(ch) = tail[offset..].chars().next() {
            // Editable SQL can keep a dollar tag in an identifier. Redaction masks glued literals.
            if separate_dollar_quote
                && ch == '$'
                && grammar.dollar_quote != DollarQuote::Disabled
                && archive_dollar_tag(grammar, &tail.as_bytes()[offset..]).is_some()
            {
                break;
            }
            if !self.word_character(ch) {
                break;
            }
            offset += ch.len_utf8();
        }
        offset
    }

    fn punctuation(&self, first: char) -> RawSpan<'a> {
        let tail = self.tail();
        if first == ';' {
            return RawSpan::Semicolon;
        }
        if tail.starts_with("...") {
            return RawSpan::Punct(&tail[..3]);
        }
        if self.options.strict_redaction {
            for operator in ["!~~*", "!~~", "~~*", "~~"] {
                if tail.starts_with(operator) {
                    return RawSpan::Punct(&tail[..operator.len()]);
                }
            }
        }
        if let Some(pair) = tail.get(..2)
            && matches!(pair, "<=" | ">=" | "<>" | "!=" | ":=" | "||" | "&&" | "<<" | ">>" | "::")
        {
            return RawSpan::Punct(pair);
        }
        if self.options.strict_redaction && ((!first.is_ascii() && first != '…') || first.is_ascii_control()) {
            return RawSpan::OpaqueText(tail);
        }
        RawSpan::Punct(&tail[..first.len_utf8()])
    }
}

impl RawSpan<'_> {
    /// Whether the comment, the literal or the quoted name ends before the text does. Every other span does.
    pub fn is_closed(self) -> bool {
        match self {
            Self::BlockComment { closed, .. }
            | Self::StringLiteral { closed, .. }
            | Self::QuotedIdentifier { closed, .. }
            | Self::DollarString { closed, .. } => closed,
            _ => true,
        }
    }

    fn byte_len(self) -> usize {
        match self {
            Self::Semicolon => 1,
            Self::Whitespace(raw)
            | Self::OpaqueText(raw)
            | Self::Placeholder(raw)
            | Self::Marker(raw)
            | Self::Guid(raw)
            | Self::Number(raw)
            | Self::Word(raw)
            | Self::Punct(raw)
            | Self::LineComment { raw, .. }
            | Self::BlockComment { raw, .. }
            | Self::StringLiteral { raw, .. }
            | Self::QuotedIdentifier { raw, .. }
            | Self::DollarString { raw, .. } => raw.len(),
        }
    }
}

fn is_executable_comment_start(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start..start + 2) != Some(b"/*") {
        return None;
    }
    match bytes.get(start + 2) {
        Some(b'!') => Some(start + 3),
        Some(b'M' | b'm') if bytes.get(start + 3) == Some(&b'!') => Some(start + 4),
        _ => None,
    }
}

fn executable_comment_end(
    grammar: &GrammarProfile,
    text: &str,
    body_start: usize,
    backslash: bool,
    double_quote: DoubleQuote,
) -> (usize, bool) {
    let bytes = text.as_bytes();
    let mut i = body_start;
    while i < bytes.len() {
        if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            return (i + 2, true);
        }
        if let Some((_, len)) = grammar.line_comment(&text[i..], grammar.span_dash_comment) {
            i += len;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            match block_comment_end(bytes, i, grammar.nested_block_comments) {
                Ok(end) => i = end,
                Err(_) => return (bytes.len(), false),
            }
        } else if bytes[i] == b'\'' {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'\'', backslash);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else if bytes[i] == b'"' {
            let dq_backslash = if double_quote == DoubleQuote::Identifier {
                grammar.double_quoted_identifier_backslash_escapes
            } else {
                backslash
            };
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'"', dq_backslash);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else if bytes[i] == b'`' && grammar.accept_backtick_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'`', grammar.backtick_identifier_backslash_escapes);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else if bytes[i] == b'[' && grammar.accept_bracket_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b']', false);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
    }
    (bytes.len(), false)
}

fn scan_block_comment_end(
    grammar: &GrammarProfile,
    text: &str,
    start: usize,
    default_backslash: bool,
    double_quote: DoubleQuote,
) -> (usize, bool) {
    let bytes = text.as_bytes();
    let plain = match block_comment_end(bytes, start, grammar.nested_block_comments) {
        Ok(end) => (end, true),
        Err(_) => (bytes.len(), false),
    };
    let Some(body_start) = grammar.executable_comments.then(|| is_executable_comment_start(bytes, start)).flatten()
    else {
        return plain;
    };
    if !plain.1 {
        return (bytes.len(), false);
    }
    let exec = executable_comment_end(grammar, text, body_start, default_backslash, double_quote);
    if !exec.1 || exec.0 != plain.0 {
        return (bytes.len(), false);
    }
    // If the grammar also models double quotes as strings, check that reading too so an embedded
    // `*/` inside a backslash-escaped double-quoted string cannot desync quote parity across modes.
    if double_quote == DoubleQuote::Identifier
        && grammar.modes.iter().any(|mode| mode.double_quote == DoubleQuote::String)
    {
        let alt = executable_comment_end(grammar, text, body_start, default_backslash, DoubleQuote::String);
        if !alt.1 || alt.0 != plain.0 {
            return (bytes.len(), false);
        }
    }
    plain
}

fn hash_starts_a_line(text: &str, byte_idx: usize) -> bool {
    let bytes = text.as_bytes();
    let mut j = byte_idx;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    j == 0 || matches!(bytes[j - 1], b'\n' | b'\r')
}

fn word_before(text: &str, byte_idx: usize) -> bool {
    text[..byte_idx].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_')
}

pub fn skip_quoted_closed_bytes(text: &str, start: usize, close: u8, backslash: bool) -> (usize, bool) {
    if !backslash {
        return match quoted_end(text.as_bytes(), start, close, false) {
            Ok(end) => (end, true),
            Err(_) => (text.len(), false),
        };
    }
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let step = text.get(i + 1..).and_then(|s| s.chars().next()).map_or(0, char::len_utf8);
            i += 1 + step;
        } else if bytes[i] == close {
            if bytes.get(i + 1) == Some(&close) {
                i += 2;
            } else {
                return (i + 1, true);
            }
        } else {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
    }
    (bytes.len(), false)
}

/// Also recognize legacy tag spellings in archived or incomplete text.
fn archive_dollar_tag<'a>(grammar: &GrammarProfile, bytes: &'a [u8]) -> Option<&'a [u8]> {
    grammar
        .dollar_quote_tag(bytes)
        .or_else(|| if grammar.dollar_quote == DollarQuote::AsciiWordTag { dollar_tag(bytes, 0) } else { None })
}

pub fn archive_dollar_quote_end(grammar: &GrammarProfile, tail: &str) -> Option<(usize, bool)> {
    let bytes = tail.as_bytes();
    let tag = archive_dollar_tag(grammar, bytes)?;
    Some(dollar_quoted_end(bytes, 0, tag).map_or((tail.len(), false), |end| (end, true)))
}

/// Resolve archive backslash escaping in at most two linear O(N) passes across the input,
/// replacing quadratic per-literal lookahead.
fn resolve_archive_backslash(
    text: &str,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
    default_backslash: bool,
    stop_at_backtick_run: usize,
    steps: &mut usize,
) -> bool {
    let primary_clean =
        scan_archive_balance(text, grammar, double_quote, default_backslash, stop_at_backtick_run, steps);
    if primary_clean {
        return default_backslash;
    }
    let alt_clean = scan_archive_balance(text, grammar, double_quote, !default_backslash, stop_at_backtick_run, steps);
    if alt_clean { !default_backslash } else { default_backslash }
}

fn scan_archive_balance(
    text: &str,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
    backslash: bool,
    stop_at_backtick_run: usize,
    steps: &mut usize,
) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let is_e_prefix = |at: usize| {
        grammar.e_prefixed_string_escapes
            && at >= 1
            && matches!(bytes[at - 1], b'e' | b'E')
            && !word_before(text, at - 1)
    };
    while i < bytes.len() {
        let before = i;
        if stop_at_backtick_run > 0 && bytes[i] == b'`' {
            let run_end = backtick_run_end(bytes, i);
            if run_end - i == stop_at_backtick_run {
                *steps = steps.saturating_add(run_end - before);
                return true;
            }
            if run_end - i > 1 || !grammar.accept_backtick_identifiers {
                i = run_end;
                *steps = steps.saturating_add(i - before);
                continue;
            }
        }
        if let Some((_, len)) = grammar.line_comment(&text[i..], DashCommentRule::Always) {
            let clipped = clip_at_backtick_run(&text[i..i + len], stop_at_backtick_run);
            i += clipped.len();
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let (end, closed) = scan_block_comment_end(grammar, text, i, backslash, double_quote);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            if !closed {
                return false;
            }
            i = end;
            continue;
        } else if !bytes[i].is_ascii()
            && let Some((_, len, closed)) = grammar.unicode_quote(&text[i..])
        {
            *steps = steps.saturating_add(len.max(1));
            if !closed {
                return false;
            }
            i += len;
            continue;
        } else if bytes[i] == b'[' && grammar.accept_bracket_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b']', false);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            if !closed {
                return false;
            }
            i = end;
            continue;
        } else if stop_at_backtick_run != 1 && bytes[i] == b'`' && grammar.accept_backtick_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'`', grammar.backtick_identifier_backslash_escapes);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            if !closed {
                return false;
            }
            i = end;
            continue;
        } else if bytes[i] == b'"' {
            let dq_backslash = if double_quote == DoubleQuote::Identifier {
                grammar.double_quoted_identifier_backslash_escapes
            } else {
                backslash
            };
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'"', dq_backslash);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            let followed_by_word = double_quote == DoubleQuote::String
                && text.get(end..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !closed || followed_by_word {
                return false;
            }
            i = end;
            continue;
        } else if bytes[i] == b'\'' {
            let (end, closed) = if is_e_prefix(i) {
                escape_string_end(text, i, grammar).map_or((text.len(), false), |end| (end, true))
            } else {
                skip_quoted_closed_bytes(text, i, b'\'', backslash)
            };
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            let followed_by_word =
                text.get(end..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !closed || followed_by_word {
                return false;
            }
            i = end;
            continue;
        } else if bytes[i] == b'$'
            && grammar.dollar_quote != DollarQuote::Disabled
            && let Some((len, closed)) = archive_dollar_quote_end(grammar, &text[i..])
        {
            *steps = steps.saturating_add(len.max(1));
            if !closed {
                return false;
            }
            i += len;
            continue;
        } else {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
        *steps = steps.saturating_add(i.saturating_sub(before).max(1));
    }
    true
}

fn backtick_run_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && bytes[end] == b'`' {
        end += 1;
    }
    end
}

fn clip_at_backtick_run(raw: &str, count: usize) -> &str {
    if count == 0 {
        return raw;
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let end = backtick_run_end(bytes, i);
            if end - i == count {
                return &raw[..i];
            }
            i = end;
        } else {
            i += 1;
        }
    }
    raw
}

/// `text` starts with an 8-4-4-4-12 hex UUID that isn't part of a longer word.
pub(crate) fn is_guid(text: &str) -> bool {
    text.len() >= 36
        && text.as_bytes()[..36].iter().enumerate().all(|(n, b)| match n {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        && !text.get(36..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_')
}

pub fn number_end_bytes(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'.') && bytes.get(i + 1) != Some(&b'.') {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                i += 1;
            }
        }
        if matches!(bytes.get(i), Some(b'p' | b'P')) {
            i += 1;
            if matches!(bytes.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
    } else if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'b' | b'B')) {
        i += 2;
        while i < bytes.len() && matches!(bytes[i], b'0' | b'1' | b'_') {
            i += 1;
        }
    } else if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'o' | b'O')) {
        i += 2;
        while i < bytes.len() && (matches!(bytes[i], b'0'..=b'7') || bytes[i] == b'_') {
            i += 1;
        }
    } else {
        let mut saw_dot = false;
        let mut saw_exp = false;
        while i < bytes.len() {
            let c = bytes[i];
            if c.is_ascii_digit() || c == b'_' {
                i += 1;
            } else if c == b'.' && !saw_dot && !saw_exp && bytes.get(i + 1) != Some(&b'.') {
                saw_dot = true;
                i += 1;
            } else if matches!(c, b'e' | b'E') && !saw_exp {
                saw_exp = true;
                i += 1;
                if matches!(bytes.get(i), Some(b'+' | b'-')) {
                    i += 1;
                }
            } else {
                break;
            }
        }
    }
    // Fail closed on glued identifier/digit suffixes (`123abc`, `0o999`, `1_2foo`).
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::{IdentifierQuote, LineCommentEnd, PredicateCase, PreviewLimit, SettingTextLiteral};

    #[test]
    fn one_line_template_protects_whole_placeholders_and_stops_at_the_display_budget() {
        let grammar = dual_backslash_grammar();
        let sql = format!("  SELECT\n  {}", "[redacted] ".repeat(20_000));
        assert_eq!(one_line_template(&sql, &grammar, 0), "");
        assert_eq!(one_line_template(&sql, &grammar, 17), "SELECT…");
        assert_eq!(one_line_template(&sql, &grammar, 18), "SELECT [redacted]…");
        assert_eq!(one_line_template(" SELECT  [redacted]  ", &grammar, 17), "SELECT [redacted]");
    }

    #[test]
    fn one_line_template_ends_at_line_comments_without_reclassifying_later_tokens() {
        let mut grammar = dual_backslash_grammar();
        grammar.redact_template_leads = &["SELECT"];
        let project = |sql: &str| one_line_template(&crate::sql::redact_sql_for_grammar(sql, &grammar), &grammar, 240);
        let source = "SELECT amount FROM orders -- private customer\nWHERE account_id = 123";
        let preview = project(source);
        assert_eq!(preview, "SELECT amount FROM orders -- …");
        assert_eq!(project(&preview), preview);
        assert_eq!(one_line_template(source, &grammar, 240), "SELECT amount FROM orders -- private customer…");
        assert_eq!(one_line_template("SELECT '--ord'\nFROM orders", &grammar, 240), "SELECT '--ord' FROM orders");
    }

    fn dual_backslash_grammar() -> GrammarProfile {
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
            redact_template_leads: &[],
            redact_ddl_modifiers: &[],
            declares_parameters: None,
            redact_explain_forms: &[],
            redact_explain_paren_options: &[],
            redact_known_non_template_leads: &[],
            redact_batch_terminator: None,
            redact_implicit_boundary_words: &[],
            redact_implicit_boundary_exceptions: &[],
            redact_cut_clauses: &[],
            redact_external_relation_functions: &[],
            redact_parameter_markers: &[],
            redact_pattern_operators: &["LIKE", "ILIKE"],
            redact_two_part_builtin_qualifiers: &[],
            compilation_recheck_directive: None,
        }
    }

    #[test]
    fn nested_comments_and_unfinished_literals_preserve_exact_utf8_boundaries() {
        let mut grammar = dual_backslash_grammar();
        grammar.nested_block_comments = true;
        grammar.accept_bracket_identifiers = true;
        let input = "é /* a /* β */ z */ [a]]β] 'unfinished";
        let mut cursor = 0;
        let mut spans = Vec::new();
        scan_spanned(input, ScanOptions::for_editor(&grammar), |start, end, span| {
            assert_eq!(cursor, start);
            assert!(start < end && input.get(start..end).is_some());
            cursor = end;
            if !matches!(span, RawSpan::Whitespace(_)) {
                spans.push(span);
            }
            true
        });
        assert_eq!(cursor, input.len());
        assert_eq!(
            spans,
            [
                RawSpan::Word("é"),
                RawSpan::BlockComment { raw: "/* a /* β */ z */", body: " a /* β */ z ", closed: true },
                RawSpan::QuotedIdentifier { raw: "[a]]β]", open: '[', close: ']', body: "a]]β", closed: true },
                RawSpan::StringLiteral { raw: "'unfinished", quote: '\'', body: "unfinished", closed: false },
            ]
        );
    }

    #[test]
    fn strict_markers_preserve_declared_parameters_and_mask_numeric_sigil_values() {
        let mut grammar = dual_backslash_grammar();
        grammar.redact_parameter_markers = &["$N", ":name", "@name"];
        let options = ScanOptions::for_redact_mode(&grammar, grammar.modes[0]);
        let mut spans = Vec::new();
        scan_spans("$1 $1,234.50 $0 $65536 :p @@id ?42 :: :=", options, |span| {
            if !matches!(span, RawSpan::Whitespace(_)) {
                spans.push(span);
            }
            true
        });
        assert_eq!(
            spans,
            [
                RawSpan::Marker("$1"),
                RawSpan::Number("$1,234.50"),
                RawSpan::Number("$0"),
                RawSpan::Number("$65536"),
                RawSpan::Marker(":p"),
                RawSpan::Marker("@@id"),
                RawSpan::Number("?42"),
                RawSpan::Punct("::"),
                RawSpan::Punct(":="),
            ]
        );
    }

    #[test]
    fn archive_quote_scan_is_linear_in_input_length() {
        let grammar = dual_backslash_grammar();
        let input = "'a\\'b' ".repeat(2_400);
        let mut scanner = Scanner::new(&input, ScanOptions::for_fingerprint(&grammar));
        let mut spans = 0usize;
        while scanner.next_span().is_some() {
            spans += 1;
        }
        assert!(spans >= 2_400);
        assert!(
            scanner.steps() <= 4 * input.len(),
            "archive scan exceeded linear step budget: {} steps for {} bytes",
            scanner.steps(),
            input.len()
        );
    }
}
