//! Lossless byte-span SQL scanner shared by `fingerprint` and `redact`, parameterized by [`GrammarProfile`] and [`DoubleQuote`].

use super::block_comment_end;
use crate::dialect::{
    Backslash, DoubleQuote, SqlMode,
    lexical::{dollar_quoted_end, dollar_tag, escape_string_end, quoted_end},
};
use crate::dialect::{DashCommentRule, DollarQuote, GrammarProfile, HashLineComment, LineCommentKind};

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
        }
    }

    pub fn for_editor(grammar: &'grammar GrammarProfile) -> Self {
        Self { archive_quotes: false, ..Self::for_fingerprint(grammar) }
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
        }
    }

    pub fn stop_at_backtick(self) -> Self {
        self.stop_at_backtick_run(1)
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
    let grammar = options.grammar;
    let default_backslash = match options.backslash_override {
        Some(Backslash::Escapes) => true,
        Some(Backslash::Literal) => false,
        None => grammar.default_string_backslash_escapes,
    };
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut prev_word_is_e = false;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        let ch = text[i..].chars().next().unwrap_or('\0');

        if options.stop_at_backtick_run > 0 && b == b'`' {
            let run_end = backtick_run_end(bytes, i);
            let run_len = run_end - i;
            if run_len == options.stop_at_backtick_run {
                let _ = visit(i, run_end, RawSpan::Punct(&text[i..run_end]));
                return;
            }
            if run_len > 1 || !grammar.accept_backtick_identifiers {
                prev_word_is_e = false;
                if !visit(i, run_end, RawSpan::Punct(&text[i..run_end])) {
                    return;
                }
                i = run_end;
                continue;
            }
        }

        // Whitespace (runs coalesced losslessly).
        if ch.is_whitespace() {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let next_ch = text[i..].chars().next().unwrap_or('\0');
                if next_ch.is_whitespace() {
                    i += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            if !visit(start, i, RawSpan::Whitespace(&text[start..i])) {
                return;
            }
            continue;
        }

        let opaque_len = if !ch.is_ascii() {
            grammar.unicode_quote(&text[i..]).map(|(_, len, _)| len)
        } else {
            grammar.parenthesized_parameter_end(&bytes[i..])
        };
        if let Some(len) = opaque_len {
            prev_word_is_e = false;
            if !visit(i, i + len, RawSpan::OpaqueText(&text[i..i + len])) {
                return;
            }
            i += len;
            continue;
        }

        if let Some((kind, len)) = grammar.line_comment(&text[i..], grammar.span_dash_comment) {
            let raw = &text[i..i + len];
            let clipped = clip_at_backtick_run(raw, options.stop_at_backtick_run);
            let end = i + clipped.len();
            prev_word_is_e = false;
            if !visit(i, end, RawSpan::LineComment { raw: clipped, kind }) {
                return;
            }
            i = end;
            continue;
        }

        // Preserve masking when the server rejects an unrecognized hash at this position.
        if !options.placeholders && b == b'#' && grammar.hash_line_comment == HashLineComment::SpaceOrBang {
            let raw = &text[i..i + grammar.line_comment_body_end(&text[i..])];
            let clipped = clip_at_backtick_run(raw, options.stop_at_backtick_run);
            let end = i + clipped.len();
            prev_word_is_e = false;
            if !visit(i, end, RawSpan::OpaqueText(clipped)) {
                return;
            }
            i = end;
            continue;
        }

        // Block comments (`/* ... */`).
        if b == b'/' && next == Some(b'*') {
            let (end, closed) = scan_block_comment_end(grammar, text, i, default_backslash, options.double_quote);
            let body_end = if closed { end - 2 } else { end };
            prev_word_is_e = false;
            if !visit(i, end, RawSpan::BlockComment { raw: &text[i..end], body: &text[i + 2..body_end], closed }) {
                return;
            }
            i = end;
            continue;
        }

        // Prefixed string literals when requested (`x'..'`, `b'..'`, `n'..'`, and on Postgres `e'..'`).
        let prefixed = options.prefixed_strings
            && (matches!(b, b'x' | b'X' | b'b' | b'B' | b'n' | b'N')
                || (grammar.e_prefixed_string_escapes && matches!(b, b'e' | b'E')))
            && next == Some(b'\'')
            && !word_before(text, i);
        if b == b'\'' || (b == b'"' && options.double_quote == DoubleQuote::String) || prefixed {
            let start = i;
            let quote = if prefixed { b'\'' } else { b };
            let quote_start = if prefixed { i + 1 } else { i };
            let force_backslash = (prefixed && matches!(b, b'e' | b'E'))
                || (!prefixed
                    && quote == b'\''
                    && grammar.e_prefixed_string_escapes
                    && prev_word_is_e
                    && i > 0
                    && matches!(bytes[i - 1], b'e' | b'E'));
            let (end, closed) = if force_backslash {
                escape_string_end(text, quote_start, grammar).map_or((text.len(), false), |end| (end, true))
            } else if options.archive_quotes {
                skip_quoted_smart_bytes(
                    grammar,
                    text,
                    quote_start,
                    quote,
                    default_backslash,
                    false,
                    options.double_quote,
                    false,
                    true,
                )
            } else {
                skip_quoted_closed_bytes(text, quote_start, quote, default_backslash)
            };
            let body_end = if closed { end - 1 } else { end };
            prev_word_is_e = false;
            if !visit(
                start,
                end,
                RawSpan::StringLiteral {
                    raw: &text[start..end],
                    quote: quote as char,
                    body: &text[(quote_start + 1).min(body_end)..body_end],
                    closed,
                },
            ) {
                return;
            }
            i = end;
            continue;
        }

        // Quoted identifiers (`"..."`, `` `...` ``, `[...]`).
        let ident_delim = match b {
            b'`' if options.stop_at_backtick_run != 1 && grammar.accept_backtick_identifiers => {
                Some(('`', b'`', grammar.backtick_identifier_backslash_escapes))
            }
            b'[' if grammar.accept_bracket_identifiers => Some(('[', b']', false)),
            b'"' if options.double_quote == DoubleQuote::Identifier => {
                Some(('"', b'"', grammar.double_quoted_identifier_backslash_escapes))
            }
            _ => None,
        };
        if let Some((open, close_byte, backslash)) = ident_delim {
            let (end, closed) = skip_quoted_closed_bytes(text, i, close_byte, backslash);
            let body_end = if closed { end - 1 } else { end };
            let body = &text[(i + 1).min(body_end)..body_end];
            prev_word_is_e = body.eq_ignore_ascii_case("e");
            if !visit(
                i,
                end,
                RawSpan::QuotedIdentifier { raw: &text[i..end], open, close: close_byte as char, body, closed },
            ) {
                return;
            }
            i = end;
            continue;
        }

        // Dollar-quoted string literals (`$$...$$` or `$tag$...$tag$`) on dialects that support them.
        if b == b'$' && grammar.dollar_quote != DollarQuote::Disabled {
            if let Some((len, closed)) = archive_dollar_quote_end(grammar, &text[i..]) {
                let end = i + len;
                prev_word_is_e = false;
                if !visit(i, end, RawSpan::DollarString { raw: &text[i..end], closed }) {
                    return;
                }
                i = end;
                continue;
            }
            if !options.placeholders {
                let mut digit_end = i + 1;
                while digit_end < bytes.len() && bytes[digit_end].is_ascii_digit() {
                    digit_end += 1;
                }
                if digit_end > i + 1 {
                    let digits = &text[i + 1..digit_end];
                    let is_decimal_money =
                        bytes.get(digit_end) == Some(&b'.') && bytes.get(digit_end + 1).is_some_and(u8::is_ascii_digit);
                    let is_comma_grouped_money = bytes.get(digit_end) == Some(&b',')
                        && bytes
                            .get(digit_end + 1..digit_end + 4)
                            .is_some_and(|tri| tri.iter().all(u8::is_ascii_digit))
                        && !bytes.get(digit_end + 4).is_some_and(u8::is_ascii_digit);
                    let is_valid_param = !digits.starts_with('0')
                        && digits.parse::<u32>().is_ok_and(|n| (1..=MAX_DOLLAR_PARAM_INDEX).contains(&n));
                    prev_word_is_e = false;
                    if is_valid_param && !is_decimal_money && !is_comma_grouped_money {
                        if !visit(i, digit_end, RawSpan::Marker(&text[i..digit_end])) {
                            return;
                        }
                        i = digit_end;
                        continue;
                    }
                    let mut end = digit_end;
                    if is_comma_grouped_money {
                        while bytes.get(end) == Some(&b',')
                            && bytes.get(end + 1..end + 4).is_some_and(|tri| tri.iter().all(u8::is_ascii_digit))
                            && !bytes.get(end + 4).is_some_and(u8::is_ascii_digit)
                        {
                            end += 4;
                        }
                        if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
                            end = number_end_bytes(bytes, end);
                        }
                    } else {
                        end = number_end_bytes(bytes, i + 1);
                    }
                    if !visit(i, end, RawSpan::Number(&text[i..end])) {
                        return;
                    }
                    i = end;
                    continue;
                }
            }
        }

        // Placeholders in fingerprint mode vs preserved parameter/variable markers in redact mode.
        if options.placeholders {
            if b == b'?' {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                prev_word_is_e = false;
                if !visit(start, i, RawSpan::Placeholder(&text[start..i])) {
                    return;
                }
                continue;
            }
            if b == b'$' && grammar.fingerprint_dollar_number_parameters && next.is_some_and(|n| n.is_ascii_digit()) {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                prev_word_is_e = false;
                if !visit(start, i, RawSpan::Placeholder(&text[start..i])) {
                    return;
                }
                continue;
            }
            if grammar.fingerprint_named_parameters.contains(&b)
                && text.get(i + 1..).and_then(|s| s.chars().next()).is_some_and(|n| n.is_alphabetic() || n == '_')
                && !(b == b':' && i > 0 && bytes[i - 1] == b':')
            {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    let c = text[i..].chars().next().unwrap_or('\0');
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                prev_word_is_e = false;
                if !visit(start, i, RawSpan::Placeholder(&text[start..i])) {
                    return;
                }
                continue;
            }
        } else if matches!(b, b'@' | b':')
            && !(b == b':' && next == Some(b':'))
            && text
                .get(i + 1..)
                .and_then(|s| s.chars().next())
                .is_some_and(|n| n.is_alphanumeric() || n == '_' || n == '@')
        {
            let mut end = i + 1 + usize::from(next == Some(b'@'));
            while end < bytes.len() {
                if grammar.dollar_quote != DollarQuote::Disabled
                    && bytes[end] == b'$'
                    && archive_dollar_tag(grammar, &bytes[end..]).is_some()
                {
                    break;
                }
                let next_ch = text[end..].chars().next().unwrap_or('\0');
                if next_ch.is_alphanumeric()
                    || matches!(next_ch, '_' | '$' | '@')
                    || (next_ch == '#' && !grammar.hash_line_comment.ends_word())
                {
                    end += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            prev_word_is_e = false;
            if !visit(i, end, RawSpan::Marker(&text[i..end])) {
                return;
            }
            i = end;
            continue;
        }

        // Unquoted UUID literals (`8-4-4-4-12` hex digits) in redact mode.
        if !options.placeholders && !word_before(text, i) && is_guid(&text[i..]) {
            let end = i + 36;
            prev_word_is_e = false;
            if !visit(i, end, RawSpan::Guid(&text[i..end])) {
                return;
            }
            i = end;
            continue;
        }

        // Numeric literals (`12`, `1.5`, `.5`, `1e-3`, `0x1F`, `0o755`, `1_234`).
        if b.is_ascii_digit() || (b == b'.' && next.is_some_and(|n| n.is_ascii_digit())) {
            let end = number_end_bytes(bytes, i);
            prev_word_is_e = false;
            if !visit(i, end, RawSpan::Number(&text[i..end])) {
                return;
            }
            i = end;
            continue;
        }

        // Words (identifiers / keywords).
        let is_word = |c: char, first: bool| {
            if !options.placeholders && first {
                c.is_alphabetic() || c == '_'
            } else {
                c.is_alphanumeric()
                    || matches!(c, '_' | '$' | '@')
                    || (c == '#' && !grammar.hash_line_comment.ends_word())
            }
        };
        if is_word(ch, true) {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                if grammar.dollar_quote != DollarQuote::Disabled
                    && bytes[i] == b'$'
                    && archive_dollar_tag(grammar, &bytes[i..]).is_some()
                {
                    break;
                }
                let next_ch = text[i..].chars().next().unwrap_or('\0');
                if is_word(next_ch, false) {
                    i += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            let word = &text[start..i];
            prev_word_is_e = word.eq_ignore_ascii_case("e");
            if !visit(start, i, RawSpan::Word(word)) {
                return;
            }
            continue;
        }

        if b == b';' {
            prev_word_is_e = false;
            if !visit(i, i + 1, RawSpan::Semicolon) {
                return;
            }
            i += 1;
            continue;
        }

        if b == b'.' && next == Some(b'.') && bytes.get(i + 2) == Some(&b'.') {
            prev_word_is_e = false;
            if !visit(i, i + 3, RawSpan::Punct(&text[i..i + 3])) {
                return;
            }
            i += 3;
            continue;
        }

        if let Some(pair) = bytes.get(i..i + 2)
            && matches!(pair, b"<=" | b">=" | b"<>" | b"!=" | b":=" | b"||" | b"&&" | b"<<" | b">>" | b"::")
        {
            if pair != b"::" {
                prev_word_is_e = false;
            }
            if !visit(i, i + 2, RawSpan::Punct(&text[i..i + 2])) {
                return;
            }
            i += 2;
            continue;
        }

        let end = i + ch.len_utf8();
        prev_word_is_e = false;
        if !visit(i, end, RawSpan::Punct(&text[i..end])) {
            return;
        }
        i = end;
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

#[allow(clippy::too_many_arguments)]
pub fn skip_quoted_smart_bytes(
    grammar: &GrammarProfile,
    text: &str,
    start: usize,
    close: u8,
    default_backslash: bool,
    force_backslash: bool,
    double_quote: DoubleQuote,
    stop_at_backtick: bool,
    sql_tokens: bool,
) -> (usize, bool) {
    if force_backslash {
        return escape_string_end(text, start, grammar).map_or((text.len(), false), |end| (end, true));
    }
    let lookahead = QuoteLookahead { double_quote, stop_at_backtick, sql_tokens };
    let (end, closed) = skip_quoted_closed_bytes(text, start, close, default_backslash);
    let (alt_end, alt_closed) = skip_quoted_closed_bytes(text, start, close, !default_backslash);
    if alt_end == end && alt_closed == closed {
        return (end, closed);
    }
    let followed_by_word =
        |pos: usize| text.get(pos..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
    let primary = quotes_clean_from_bytes(grammar, text, end, alt_end, close, default_backslash, lookahead);
    let alternative = quotes_clean_from_bytes(grammar, text, alt_end, end, close, !default_backslash, lookahead);
    if primary == QuoteSuffix::ContestedComment || alternative == QuoteSuffix::ContestedComment {
        return (text.len(), false);
    }
    let primary_ok = closed && !followed_by_word(end) && matches!(primary, QuoteSuffix::Clean(_));
    let alt_ok = alt_closed && !followed_by_word(alt_end) && matches!(alternative, QuoteSuffix::Clean(_));
    match (primary_ok, alt_ok) {
        (true, false) => (end, closed),
        (false, true) => (alt_end, alt_closed),
        (true, true) | (false, false) => (text.len(), false),
    }
}

#[derive(Clone, Copy)]
struct QuoteLookahead {
    double_quote: DoubleQuote,
    stop_at_backtick: bool,
    sql_tokens: bool,
}

#[derive(PartialEq, Eq)]
enum QuoteSuffix {
    Clean(usize),
    Invalid,
    ContestedComment,
}

fn quotes_clean_from_bytes(
    grammar: &GrammarProfile,
    text: &str,
    mut i: usize,
    other_quote_end: usize,
    close: u8,
    backslash: bool,
    lookahead: QuoteLookahead,
) -> QuoteSuffix {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let is_e_prefix = |at: usize| {
        lookahead.sql_tokens
            && grammar.e_prefixed_string_escapes
            && at >= 1
            && matches!(bytes[at - 1], b'e' | b'E')
            && !word_before(text, at - 1)
    };
    while i < bytes.len() && !(lookahead.stop_at_backtick && bytes[i] == b'`') {
        if let Some((_, end)) = grammar.line_comment(&text[i..], DashCommentRule::Always) {
            // A comment opener within the longer reading might be literal data. It cannot
            // establish an earlier close by making the remainder look balanced.
            if i < other_quote_end {
                return QuoteSuffix::ContestedComment;
            }
            i += end;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if i < other_quote_end {
                return QuoteSuffix::ContestedComment;
            }
            let (end, closed) = scan_block_comment_end(grammar, text, i, backslash, lookahead.double_quote);
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i = end;
        } else if lookahead.sql_tokens
            && !bytes[i].is_ascii()
            && let Some((_, len, closed)) = grammar.unicode_quote(&text[i..])
        {
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i += len;
        } else if lookahead.sql_tokens && bytes[i] == b'[' && grammar.accept_bracket_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b']', false);
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i = end;
        } else if lookahead.sql_tokens
            && !lookahead.stop_at_backtick
            && bytes[i] == b'`'
            && grammar.accept_backtick_identifiers
        {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'`', grammar.backtick_identifier_backslash_escapes);
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i = end;
        } else if lookahead.sql_tokens && bytes[i] == b'"' && close != b'"' {
            let dq_backslash = if lookahead.double_quote == DoubleQuote::Identifier {
                grammar.double_quoted_identifier_backslash_escapes
            } else {
                backslash
            };
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'"', dq_backslash);
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i = end;
        } else if lookahead.sql_tokens && bytes[i] == b'\'' && close != b'\'' {
            let (end, closed) = if is_e_prefix(i) {
                escape_string_end(text, i, grammar).map_or((text.len(), false), |end| (end, true))
            } else {
                skip_quoted_closed_bytes(text, i, b'\'', backslash)
            };
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i = end;
        } else if lookahead.sql_tokens
            && bytes[i] == b'$'
            && grammar.dollar_quote != DollarQuote::Disabled
            && let Some((len, closed)) = archive_dollar_quote_end(grammar, &text[i..])
        {
            if !closed {
                return QuoteSuffix::Invalid;
            }
            i += len;
        } else if bytes[i] == close {
            count += 1;
            let (end, closed) = if close == b'\'' && is_e_prefix(i) {
                escape_string_end(text, i, grammar).map_or((text.len(), false), |end| (end, true))
            } else {
                skip_quoted_closed_bytes(text, i, close, backslash)
            };
            let followed_by_word =
                text.get(end..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !closed || followed_by_word {
                return QuoteSuffix::Invalid;
            }
            i = end;
        } else {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
    }
    QuoteSuffix::Clean(count)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProseSpan<'a> {
    Plain(&'a str),
    CodeFence { fence: &'a str, content_start: usize },
    OuterString { quote: char, is_e_quote: bool, quote_start: usize },
    DollarString { closed: bool },
    UnicodeQuote,
    Guid,
}

fn is_prose_string_prefix(word: &str) -> bool {
    (word.len() == 1 && matches!(word.as_bytes()[0].to_ascii_uppercase(), b'N' | b'E' | b'X' | b'B' | b'Q'))
        || (word.starts_with('_')
            && word.len() > 1
            && word[1..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// Tokenize prose text through the canonical scanner so Markdown code fences (of any backtick length),
/// outer SQL literals (single quotes, prefixed/charset quotes, string-mode double quotes, dollar quotes,
/// Unicode quotes), and unquoted GUIDs are never parsed by ad-hoc loops outside `scanner.rs`.
///
/// The visitor returns `Some(next_byte_offset)` to continue scanning from that offset, or `None` to stop.
pub(crate) fn scan_prose<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
    mut visit: impl FnMut(usize, usize, ProseSpan<'a>) -> Option<usize>,
) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut plain_start = 0usize;
    let mut prev_word_start: Option<usize> = None;

    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');
        let special = if ch == '`' {
            let run_end = backtick_run_end(bytes, i);
            Some((i, run_end, ProseSpan::CodeFence { fence: &text[i..run_end], content_start: run_end }))
        } else if !ch.is_ascii()
            && let Some((_, len, _)) = grammar.unicode_quote(&text[i..])
        {
            Some((i, i + len, ProseSpan::UnicodeQuote))
        } else if ch == '"' && double_quote == DoubleQuote::String {
            Some((i, i + 1, ProseSpan::OuterString { quote: '"', is_e_quote: false, quote_start: i }))
        } else if ch == '\'' {
            let prev_word = prev_word_start.map(|start| &text[start..i]);
            let is_sql_string = prev_word.is_none_or(is_prose_string_prefix);
            if is_sql_string {
                let is_e_quote =
                    grammar.e_prefixed_string_escapes && prev_word.is_some_and(|w| w.eq_ignore_ascii_case("e"));
                Some((i, i + 1, ProseSpan::OuterString { quote: '\'', is_e_quote, quote_start: i }))
            } else {
                None
            }
        } else if ch == '$'
            && let Some((len, closed)) = archive_dollar_quote_end(grammar, &text[i..])
        {
            Some((i, i + len, ProseSpan::DollarString { closed }))
        } else if prev_word_start.is_none() && is_guid(&text[i..]) {
            Some((i, i + 36, ProseSpan::Guid))
        } else {
            None
        };

        if let Some((start, end, span)) = special {
            if plain_start < start && visit(plain_start, start, ProseSpan::Plain(&text[plain_start..start])).is_none() {
                return;
            }
            let Some(next_i) = visit(start, end, span) else {
                return;
            };
            i = next_i;
            plain_start = next_i;
            prev_word_start = None;
            continue;
        }

        if ch.is_alphanumeric() || ch == '_' {
            prev_word_start.get_or_insert(i);
        } else {
            prev_word_start = None;
        }
        i += ch.len_utf8();
    }

    if plain_start < bytes.len() {
        let _ = visit(plain_start, bytes.len(), ProseSpan::Plain(&text[plain_start..]));
    }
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
