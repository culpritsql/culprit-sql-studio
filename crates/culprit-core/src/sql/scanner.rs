//! Lossless byte-span SQL scanner shared by `fingerprint` and `redact`, parameterized by [`SqlSyntax`] and [`DoubleQuote`].

use super::lexer::{DoubleQuote, block_comment_end, dollar_quoted_end, dollar_tag, quoted_end};
use crate::SqlSyntax;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScanOptions {
    pub syntax: SqlSyntax,
    pub double_quote: DoubleQuote,
    /// Recognize `x'..'`, `b'..'`, `n'..'`, and (on Postgres) `e'..'` as a single `StringLiteral` span.
    pub prefixed_strings: bool,
    /// Emit dialect placeholders (`?`, `?1`, `$1`, `:p`, `@p`, `$p`) as `Placeholder`; otherwise preserve `$1`/`@p`/`:p` as `Marker`.
    pub placeholders: bool,
}

impl ScanOptions {
    pub fn for_fingerprint(syntax: SqlSyntax) -> Self {
        Self {
            syntax,
            double_quote: if syntax == SqlSyntax::Mysql { DoubleQuote::String } else { DoubleQuote::Identifier },
            prefixed_strings: true,
            placeholders: true,
        }
    }

    pub fn for_redact(syntax: SqlSyntax, double_quote: DoubleQuote) -> Self {
        Self { syntax, double_quote, prefixed_strings: false, placeholders: false }
    }

    pub fn default_backslash(self) -> bool {
        matches!(self.syntax, SqlSyntax::Mysql | SqlSyntax::Clickhouse)
    }

    pub fn hash_comments(self) -> bool {
        matches!(self.syntax, SqlSyntax::Mysql | SqlSyntax::Clickhouse)
    }

    pub fn backticks(self) -> bool {
        matches!(self.syntax, SqlSyntax::Mysql | SqlSyntax::Sqlite | SqlSyntax::Clickhouse)
    }

    pub fn brackets(self) -> bool {
        matches!(self.syntax, SqlSyntax::Mssql | SqlSyntax::Sqlite)
    }

    pub fn named_parameters(self) -> &'static [u8] {
        match self.syntax {
            SqlSyntax::Mssql => b"@",
            SqlSyntax::Sqlite => b":@$",
            SqlSyntax::Mysql | SqlSyntax::Postgres | SqlSyntax::Clickhouse => b"",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RawSpan<'a> {
    Whitespace(&'a str),
    /// `-- ...` or `# ...` up to (not including) `\r` or `\n`.
    LineComment {
        raw: &'a str,
        hash: bool,
    },
    /// `/* ... */` (nested except on MySQL).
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
    Number(&'a str),
    Word(&'a str),
    Semicolon,
    Punct(&'a str),
}

pub(crate) fn scan_spans<'a>(text: &'a str, options: ScanOptions, mut visit: impl FnMut(RawSpan<'a>) -> bool) {
    let syntax = options.syntax;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut prev_word_is_e = false;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        let ch = text[i..].chars().next().unwrap_or('\0');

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
            if !visit(RawSpan::Whitespace(&text[start..i])) {
                return;
            }
            continue;
        }

        // Line comments (`#` on MySQL/ClickHouse; `--` everywhere, requiring whitespace/EOF after `--` on MySQL).
        let is_dash_comment = b == b'-'
            && next == Some(b'-')
            && (syntax != SqlSyntax::Mysql
                || text.get(i + 2..).and_then(|s| s.chars().next()).is_none_or(char::is_whitespace));
        if (options.hash_comments() && b == b'#') || is_dash_comment {
            let start = i;
            let end = bytes[i..].iter().position(|&x| matches!(x, b'\n' | b'\r')).map_or(bytes.len(), |p| i + p);
            prev_word_is_e = false;
            if !visit(RawSpan::LineComment { raw: &text[start..end], hash: b == b'#' }) {
                return;
            }
            i = end;
            continue;
        }

        // Block comments (`/* ... */`).
        if b == b'/' && next == Some(b'*') {
            let nests = syntax != SqlSyntax::Mysql;
            let (end, closed) = match block_comment_end(bytes, i, nests) {
                Ok(end) => (end, true),
                Err(_) => (bytes.len(), false),
            };
            let body_end = if closed { end - 2 } else { end };
            prev_word_is_e = false;
            if !visit(RawSpan::BlockComment { raw: &text[i..end], body: &text[i + 2..body_end], closed }) {
                return;
            }
            i = end;
            continue;
        }

        // Prefixed string literals when requested (`x'..'`, `b'..'`, `n'..'`, and on Postgres `e'..'`).
        let prefixed = options.prefixed_strings
            && (matches!(b, b'x' | b'X' | b'b' | b'B' | b'n' | b'N')
                || (syntax == SqlSyntax::Postgres && matches!(b, b'e' | b'E')))
            && next == Some(b'\'')
            && !word_before(text, i);
        if b == b'\'' || (b == b'"' && options.double_quote == DoubleQuote::String) || prefixed {
            let start = i;
            let quote = if prefixed { b'\'' } else { b };
            let quote_start = if prefixed { i + 1 } else { i };
            let force_backslash = (prefixed && matches!(b, b'e' | b'E'))
                || (!prefixed
                    && quote == b'\''
                    && syntax == SqlSyntax::Postgres
                    && prev_word_is_e
                    && i > 0
                    && matches!(bytes[i - 1], b'e' | b'E'));
            let (end, closed) =
                skip_quoted_smart_bytes(text, quote_start, quote, options.default_backslash(), force_backslash, false);
            let body_end = if closed { end - 1 } else { end };
            prev_word_is_e = false;
            if !visit(RawSpan::StringLiteral {
                raw: &text[start..end],
                quote: quote as char,
                body: &text[(quote_start + 1).min(body_end)..body_end],
                closed,
            }) {
                return;
            }
            i = end;
            continue;
        }

        // Quoted identifiers (`"..."`, `` `...` ``, `[...]`).
        let ident_delim = match b {
            b'`' if options.backticks() => Some(('`', b'`', syntax == SqlSyntax::Clickhouse)),
            b'[' if options.brackets() => Some(('[', b']', false)),
            b'"' if options.double_quote == DoubleQuote::Identifier => {
                Some(('"', b'"', syntax == SqlSyntax::Clickhouse))
            }
            _ => None,
        };
        if let Some((open, close_byte, backslash)) = ident_delim {
            let (end, closed) = skip_quoted_closed_bytes(text, i, close_byte, backslash);
            let body_end = if closed { end - 1 } else { end };
            let body = &text[(i + 1).min(body_end)..body_end];
            prev_word_is_e = body.eq_ignore_ascii_case("e");
            if !visit(RawSpan::QuotedIdentifier { raw: &text[i..end], open, close: close_byte as char, body, closed }) {
                return;
            }
            i = end;
            continue;
        }

        // Dollar-quoted string literals (`$$...$$` or `$tag$...$tag$`) on Postgres/Yugabyte/ClickHouse.
        if b == b'$' && syntax.dollar_quoted_strings() {
            if let Some(tag) = dollar_tag(bytes, i) {
                let (end, closed) = match dollar_quoted_end(bytes, i, tag) {
                    Ok(end) => (end, true),
                    Err(_) => (bytes.len(), false),
                };
                prev_word_is_e = false;
                if !visit(RawSpan::DollarString { raw: &text[i..end], closed }) {
                    return;
                }
                i = end;
                continue;
            }
            if !options.placeholders {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                prev_word_is_e = false;
                if !visit(RawSpan::Marker(&text[i..end])) {
                    return;
                }
                i = end;
                continue;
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
                if !visit(RawSpan::Placeholder(&text[start..i])) {
                    return;
                }
                continue;
            }
            if b == b'$' && syntax != SqlSyntax::Mysql && next.is_some_and(|n| n.is_ascii_digit()) {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                prev_word_is_e = false;
                if !visit(RawSpan::Placeholder(&text[start..i])) {
                    return;
                }
                continue;
            }
            if options.named_parameters().contains(&b)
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
                if !visit(RawSpan::Placeholder(&text[start..i])) {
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
                if syntax.dollar_quoted_strings() && bytes[end] == b'$' && dollar_tag(bytes, end).is_some() {
                    break;
                }
                let next_ch = text[end..].chars().next().unwrap_or('\0');
                if next_ch.is_alphanumeric() || matches!(next_ch, '_' | '$' | '#' | '@') {
                    end += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            prev_word_is_e = false;
            if !visit(RawSpan::Marker(&text[i..end])) {
                return;
            }
            i = end;
            continue;
        }

        // Numeric literals (`12`, `1.5`, `.5`, `1e-3`, `0x1F`).
        if b.is_ascii_digit() || (b == b'.' && next.is_some_and(|n| n.is_ascii_digit())) {
            let end = number_end_bytes(bytes, i);
            prev_word_is_e = false;
            if !visit(RawSpan::Number(&text[i..end])) {
                return;
            }
            i = end;
            continue;
        }

        // Words (identifiers / keywords).
        let is_word = |c: char, first: bool| {
            if options.placeholders {
                c.is_alphanumeric() || c == '_' || c == '$' || c == '@' || (c == '#' && !options.hash_comments())
            } else if first {
                c.is_alphabetic() || c == '_'
            } else {
                c.is_alphanumeric() || matches!(c, '_' | '$' | '#' | '@')
            }
        };
        if is_word(ch, true) {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                if syntax.dollar_quoted_strings() && bytes[i] == b'$' && dollar_tag(bytes, i).is_some() {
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
            if !visit(RawSpan::Word(word)) {
                return;
            }
            continue;
        }

        if b == b';' {
            prev_word_is_e = false;
            if !visit(RawSpan::Semicolon) {
                return;
            }
            i += 1;
            continue;
        }

        if b == b'.' && next == Some(b'.') && bytes.get(i + 2) == Some(&b'.') {
            prev_word_is_e = false;
            if !visit(RawSpan::Punct(&text[i..i + 3])) {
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
            if !visit(RawSpan::Punct(&text[i..i + 2])) {
                return;
            }
            i += 2;
            continue;
        }

        let end = i + ch.len_utf8();
        prev_word_is_e = false;
        if !visit(RawSpan::Punct(&text[i..end])) {
            return;
        }
        i = end;
    }
}

fn word_before(text: &str, byte_idx: usize) -> bool {
    text[..byte_idx].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_')
}

pub(crate) fn skip_quoted_closed_bytes(text: &str, start: usize, close: u8, backslash: bool) -> (usize, bool) {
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

pub(crate) fn skip_quoted_smart_bytes(
    text: &str,
    start: usize,
    close: u8,
    default_backslash: bool,
    force_backslash: bool,
    stop_at_backtick: bool,
) -> (usize, bool) {
    let (end, closed) = skip_quoted_closed_bytes(text, start, close, default_backslash || force_backslash);
    if force_backslash {
        return (end, closed);
    }
    let (alt_end, alt_closed) = skip_quoted_closed_bytes(text, start, close, !default_backslash);
    if alt_end == end && alt_closed == closed {
        return (end, closed);
    }
    let followed_by_word =
        |pos: usize| text.get(pos..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
    let (primary_clean, _) = quotes_clean_from_bytes(text, end, close, default_backslash, stop_at_backtick);
    let primary_ok = closed && !followed_by_word(end) && primary_clean;
    if !primary_ok {
        let (alt_clean, alt_quotes) =
            quotes_clean_from_bytes(text, alt_end, close, !default_backslash, stop_at_backtick);
        let switch_to_literal = default_backslash && alt_end < end;
        if alt_closed && !followed_by_word(alt_end) && alt_clean && (!switch_to_literal || alt_quotes > 0) {
            return (alt_end, alt_closed);
        }
    }
    (end, closed)
}

fn quotes_clean_from_bytes(
    text: &str,
    mut i: usize,
    close: u8,
    backslash: bool,
    stop_at_backtick: bool,
) -> (bool, usize) {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    while i < bytes.len() && !(stop_at_backtick && bytes[i] == b'`') {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i = bytes[i..].iter().position(|&x| matches!(x, b'\n' | b'\r')).map_or(bytes.len(), |p| i + p);
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = block_comment_end(bytes, i, true).unwrap_or(bytes.len());
        } else if bytes[i] == close {
            count += 1;
            let (end, closed) = skip_quoted_closed_bytes(text, i, close, backslash);
            let followed_by_word =
                text.get(end..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !closed || followed_by_word {
                return (false, count);
            }
            i = end;
        } else {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
    }
    (true, count)
}

pub(crate) fn number_end_bytes(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
        i += 2;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
        return i;
    }
    if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'b' | b'B')) {
        i += 2;
        while i < bytes.len() && matches!(bytes[i], b'0' | b'1') {
            i += 1;
        }
        return i;
    }
    while i < bytes.len() {
        let c = bytes[i];
        let exponent_sign = matches!(c, b'+' | b'-') && matches!(bytes.get(i.wrapping_sub(1)), Some(b'e' | b'E'));
        if c.is_ascii_digit() || c == b'.' || matches!(c, b'e' | b'E') || exponent_sign {
            i += 1;
        } else {
            break;
        }
    }
    i
}
