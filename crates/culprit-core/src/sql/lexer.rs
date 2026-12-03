//! Low-level SQL lexical scanning across engine quoting and comment modes, shared by statement safety,
//! static predicate matching, and plan predicate inspection.

pub(crate) use crate::dialect::{DoubleQuote, SqlToken as Token};
use std::ops::Range;

use crate::{
    Engine,
    dialect::{Backslash, GrammarProfile, SqlMode as Mode},
};
pub use culprit_model::error_detail::LexError;

/// Top-level tokens, with literals and comments skipped. Errors on text it can't lex safely.
pub(crate) fn lex_for_grammar<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    mode: Mode,
) -> std::result::Result<Vec<Token<'a>>, LexError> {
    let mut tokens = Vec::new();
    lex_into_grammar(text, grammar, mode, &mut tokens, &mut |_| {}, &mut |_| {}).map(|()| tokens)
}

/// Every reading of `text` under the server settings that change lexing (see [`GrammarProfile::modes`]). A setting under which the
/// text has a quote that never closes is one where the server rejects the text whole, so that reading is left out — as
/// long as nothing before the open quote could run on its own: MySQL runs multi-statement text a statement at a time, so
/// a `;` before it keeps the error. Every other error (comments, executable comments, invisible characters) refuses the
/// text in any reading, and at least one reading must succeed.
#[allow(dead_code, reason = "Stage 2b compatibility entry until the wrapper removal")]
pub(crate) fn readings(text: &str, engine: Engine) -> std::result::Result<Vec<Vec<Token<'_>>>, LexError> {
    readings_for_grammar(text, engine.grammar())
}

pub(crate) fn readings_for_grammar<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
) -> std::result::Result<Vec<Vec<Token<'a>>>, LexError> {
    scan_readings(text, grammar).map(|readings| readings.into_iter().map(|reading| reading.tokens).collect())
}
struct Reading<'a> {
    tokens: Vec<Token<'a>>,
    comments: Vec<&'a str>,
    literals: Vec<&'a str>,
}

/// Expression classifiers need to reject literal arguments rather than lose them in the statement token view.
#[allow(dead_code, reason = "Stage 2b compatibility entry until the wrapper removal")]
pub(crate) fn literal_free_readings(text: &str, engine: Engine) -> Option<Vec<Vec<Token<'_>>>> {
    literal_free_readings_for_grammar(text, engine.grammar())
}

pub(crate) fn literal_free_readings_for_grammar<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
) -> Option<Vec<Vec<Token<'a>>>> {
    let readings = scan_readings(text, grammar).ok()?;
    if readings.iter().any(|reading| !reading.literals.is_empty()) {
        return None;
    }
    Some(readings.into_iter().map(|reading| reading.tokens).collect())
}
/// Exact quoted fragments reported by the same scanner, only when every lexical mode agrees.
/// Callers can bind a closed literal operand without dropping or rewriting other original SQL.
#[allow(dead_code, reason = "Stage 2b compatibility entry until the wrapper removal")]
pub(crate) fn literal_fragments(text: &str, engine: Engine) -> Option<Vec<&str>> {
    literal_fragments_for_grammar(text, engine.grammar())
}

pub(crate) fn literal_fragments_for_grammar<'a>(text: &'a str, grammar: &GrammarProfile) -> Option<Vec<&'a str>> {
    let readings = scan_readings(text, grammar).ok()?;
    let first = &readings.first()?.literals;
    readings.iter().all(|reading| reading.literals == *first).then(|| first.clone())
}
fn scan_readings<'a>(text: &'a str, grammar: &GrammarProfile) -> std::result::Result<Vec<Reading<'a>>, LexError> {
    let mut out = Vec::new();
    for &mode in grammar.modes {
        let mut tokens = Vec::new();
        let mut comments = Vec::new();
        let mut literals = Vec::new();
        match lex_into_grammar(
            text,
            grammar,
            mode,
            &mut tokens,
            &mut |comment| comments.push(comment),
            &mut |literal| literals.push(literal),
        ) {
            Ok(()) => out.push(Reading { tokens, comments, literals }),
            Err(error) => {
                let ran_before = grammar.unclosed_quote_after_separator_is_error
                    && tokens.iter().any(|token| matches!(token, Token::Semicolon(_)));
                if error != LexError::UnclosedQuote || ran_before {
                    return Err(error);
                }
            }
        }
    }
    if out.is_empty() { Err(LexError::UnclosedQuote) } else { Ok(out) }
}
/// Byte ranges of whole qualified names containing an identifier that was not decoded.
pub fn opaque_identifier_spans(text: &str, grammar: &GrammarProfile) -> Result<Vec<Range<usize>>, LexError> {
    if grammar.unicode_quotes.is_none() {
        return Ok(Vec::new());
    }
    let component = |token| {
        let (raw, delimiter, opaque) = match token {
            Token::Word(raw) => (raw, 0, false),
            Token::Quoted(raw, _) => (raw, 1, false),
            Token::OpaqueIdentifier(raw) => (raw, 0, true),
            _ => return None,
        };
        let start = raw.as_ptr() as usize - text.as_ptr() as usize;
        Some((start - delimiter..start + raw.len() + delimiter, opaque))
    };
    let mut spans = Vec::new();
    for reading in readings_for_grammar(text, grammar)? {
        let mut tokens = reading.into_iter().peekable();
        while let Some(token) = tokens.next() {
            let Some((mut span, mut opaque)) = component(token) else { continue };
            while tokens.next_if(|token| *token == Token::Punct('.')).is_some() {
                let Some((next, next_opaque)) = tokens.peek().copied().and_then(component) else { break };
                tokens.next();
                span.end = next.end;
                opaque |= next_opaque;
            }
            if opaque {
                spans.push(span);
            }
        }
    }
    spans.sort_unstable_by_key(|span| (span.start, span.end));
    spans.dedup();
    Ok(spans)
}

/// Actual block comments, excluding strings and quoted identifiers. Ambiguous server modes return None.
pub fn block_comments(text: &str, engine: Engine) -> std::result::Result<Option<Vec<&str>>, LexError> {
    block_comments_for_grammar(text, engine.grammar())
}

pub fn block_comments_for_grammar<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
) -> Result<Option<Vec<&'a str>>, LexError> {
    let readings = scan_readings(text, grammar)?;
    let Some(first) = readings.first() else { return Ok(None) };
    if readings.iter().any(|reading| reading.comments != first.comments) {
        return Ok(None);
    }
    Ok(Some(first.comments.clone()))
}

/// Completed comments in a native SQL prefix, which can end inside a string or comment.
/// A marker is established only when every supported lexical mode agrees on those comments.
pub fn block_comments_in_prefix(text: &str, engine: Engine) -> std::result::Result<Option<Vec<&str>>, LexError> {
    block_comments_in_prefix_for_grammar(text, engine.grammar())
}

pub fn block_comments_in_prefix_for_grammar<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
) -> Result<Option<Vec<&'a str>>, LexError> {
    let mut agreed = None;
    for &mode in grammar.modes {
        let mut comments = Vec::new();
        let result =
            lex_into_grammar(text, grammar, mode, &mut Vec::new(), &mut |comment| comments.push(comment), &mut |_| {});
        match result {
            Ok(()) | Err(LexError::UnclosedQuote | LexError::UnclosedComment | LexError::UnclosedDollarQuote) => {}
            Err(error) => return Err(error),
        }
        if agreed.as_ref().is_some_and(|before| before != &comments) {
            return Ok(None);
        }
        agreed = Some(comments);
    }
    Ok(agreed)
}

fn lex_into_grammar<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    mode: Mode,
    tokens: &mut Vec<Token<'a>>,
    comment: &mut impl FnMut(&'a str),
    literal: &mut impl FnMut(&'a str),
) -> std::result::Result<(), LexError> {
    lex_with_spans(text, grammar, mode, tokens, comment, literal, &mut |_| {})
}

pub(super) fn lex_with_spans<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    mode: Mode,
    tokens: &mut Vec<Token<'a>>,
    comment: &mut impl FnMut(&'a str),
    literal: &mut impl FnMut(&'a str),
    code: &mut impl FnMut(std::ops::Range<usize>),
) -> std::result::Result<(), LexError> {
    let backslash = mode.backslash;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let mut trivia = false;
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();
        if c >= 0x80
            && let Some((kind, len, closed)) = grammar.unicode_quote(&text[i..])
        {
            if !closed {
                return Err(LexError::UnclosedQuote);
            }
            i += len;
            match kind {
                DoubleQuote::String => literal(&text[start..i]),
                DoubleQuote::Identifier => tokens.push(Token::OpaqueIdentifier(&text[start..i])),
            }
            code(start..i);
            continue;
        }
        if let Some(len) = grammar.parenthesized_parameter_end(&bytes[i..]) {
            i += len;
            tokens.push(Token::Punct(c as char));
            code(start..i);
            continue;
        }
        if let Some((_, end)) = grammar.line_comment(&text[i..], grammar.read_dash_comment) {
            // The boundary helper leaves CRLF in trivia. A CR inside the comment is bare, so the server or
            // transport could treat following text as code where this profile keeps it in the comment.
            if bytes[i..i + end].contains(&b'\r') {
                return Err(LexError::UnusualWhitespace);
            }
            i += end;
            continue;
        }
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c' => {
                i += 1;
                trivia = true;
            }
            b';' => {
                tokens.push(Token::Semicolon(i));
                i += 1;
            }
            b'/' if next == Some(b'*') => {
                if grammar.executable_comments && matches!(bytes.get(i + 2), Some(b'!') | Some(b'M')) {
                    // `/*! … */` and MariaDB's `/*M! … */` are executed by the server, so they are code, not comments.
                    let executable = bytes.get(i + 2) == Some(&b'!') || bytes.get(i + 3) == Some(&b'!');
                    if executable {
                        return Err(LexError::ExecutableComment);
                    }
                }
                let end = block_comment_end(bytes, i, grammar.nested_block_comments)?;
                comment(&text[i..end]);
                i = end;
                trivia = true;
            }
            b'\'' => {
                let end = quoted_end(bytes, i, b'\'', backslash == Backslash::Escapes)?;
                literal(&text[i..end]);
                i = end;
            }
            b'"' => {
                // A string (MySQL by default, SQL Server with QUOTED_IDENTIFIER OFF) or a name (ANSI_QUOTES, Postgres,
                // QUOTED_IDENTIFIER ON). Strings and names have separate backslash rules.
                let string = mode.double_quote == DoubleQuote::String;
                let escapes = if string {
                    backslash == Backslash::Escapes
                } else {
                    grammar.double_quoted_identifier_backslash_escapes
                };
                let end = quoted_end(bytes, i, b'"', escapes)?;
                if string {
                    literal(&text[i..end]);
                } else {
                    tokens.push(Token::Quoted(&text[i + 1..end - 1], b'"'));
                }
                i = end;
            }
            b'`' if grammar.accept_backtick_identifiers => {
                let end = quoted_end(bytes, i, b'`', grammar.backtick_identifier_backslash_escapes)?;
                tokens.push(Token::Quoted(&text[i + 1..end - 1], b'`'));
                i = end;
            }
            b'[' if grammar.accept_bracket_identifiers => {
                let end = quoted_end(bytes, i, b']', false)?;
                tokens.push(Token::Quoted(&text[i + 1..end - 1], b']'));
                i = end;
            }
            b'$' => {
                if let Some(len) = dollar_quote_end(grammar, &text[i..])? {
                    literal(&text[i..i + len]);
                    i += len;
                } else {
                    tokens.push(Token::Punct('$'));
                    i += 1;
                }
            }
            // Characters servers may read as whitespace (or ignore) but this lexer would take for part of a word or a
            // symbol: a non-breaking space or zero-width space between `1` and `EXEC` must never hide the keyword.
            _ if c < 0x20 || c == 0x7f || (c >= 0x80 && text[i..].chars().next().is_some_and(invisible)) => {
                return Err(LexError::UnusualWhitespace);
            }
            _ if is_word_start(c) && (c != b'@' || grammar.statement_word_extra_continue.contains(&c)) => {
                let start = i;
                while i < bytes.len()
                    && is_word_part(bytes[i])
                    && (!matches!(bytes[i], b'@' | b'#') || grammar.statement_word_extra_continue.contains(&bytes[i]))
                    && (bytes[i] != b'#' || !grammar.hash_line_comment.ends_word())
                    && !(matches!(bytes[i], b'@' | b'#')
                        && i > start
                        && grammar.parenthesized_parameter_end(&bytes[i..]).is_some())
                    && !(bytes[i] >= 0x80
                        && i > start
                        && text.is_char_boundary(i)
                        && grammar.starts_unicode_quote(&text[i..]))
                {
                    i += 1;
                }
                let word = &text[start..i];
                // Inside a word too: `pg_stat_reset<zero-width space>()` must not read as an unknown name here while
                // a server sees the function.
                if word.chars().any(invisible) {
                    return Err(LexError::UnusualWhitespace);
                }
                // Postgres E'…' strings always treat backslashes as escapes.
                if grammar.e_prefixed_string_escapes && word.eq_ignore_ascii_case("e") && bytes.get(i) == Some(&b'\'') {
                    let end = escape_string_end(text, i, grammar)?;
                    literal(&text[start..end]);
                    i = end;
                } else {
                    tokens.push(Token::Word(word));
                }
            }
            _ => {
                // Skip the whole UTF-8 sequence so slicing stays on character boundaries.
                let ch = text[i..].chars().next().unwrap_or('?');
                tokens.push(Token::Punct(ch));
                i += ch.len_utf8();
            }
        }
        if !trivia {
            code(start..i);
        }
    }
    Ok(())
}

/// The end of a PostgreSQL-style escape string from its opening ASCII single quote, including continuations.
pub fn escape_string_end(text: &str, from: usize, grammar: &GrammarProfile) -> Result<usize, LexError> {
    let mut end = quoted_end(text.as_bytes(), from, b'\'', true)?;
    while let Some(next_quote) = grammar.escape_string_continuation(&text[end..]) {
        end = quoted_end(text.as_bytes(), end + next_quote, b'\'', true)?;
    }
    Ok(end)
}

/// Whitespace, controls and format characters outside ASCII: invisible, and lexed differently by different servers.
pub(crate) fn invisible(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FEFF}'
        )
}

pub(crate) fn is_word_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'@' || c >= 0x80
}

pub(crate) fn is_word_part(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c == b'@' || c == b'#' || c >= 0x80
}

/// End of a comment at either CR or LF. Grammar-aware readers use [`GrammarProfile::line_comment`].
pub fn line_end(bytes: &[u8], from: usize) -> usize {
    bytes[from..].iter().position(|b| matches!(b, b'\n' | b'\r')).map_or(bytes.len(), |p| from + p + 1)
}

/// The byte after the closing `*/`. The grammar decides whether inner openers increase depth.
pub fn block_comment_end(bytes: &[u8], from: usize, nests: bool) -> std::result::Result<usize, LexError> {
    if !nests {
        return bytes
            .get(from..)
            .and_then(|tail| tail.strip_prefix(b"/*"))
            .and_then(|body| body.windows(2).position(|pair| pair == b"*/"))
            .map(|offset| from + offset + 4)
            .ok_or(LexError::UnclosedComment);
    }
    let mut depth = 0usize;
    let mut i = from;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err(LexError::UnclosedComment)
}

/// The index after a quoted run opened at `from` with `close` (doubled `close` is an escaped one).
pub fn quoted_end(
    bytes: &[u8],
    from: usize,
    close: u8,
    backslash_escapes: bool,
) -> std::result::Result<usize, LexError> {
    let mut i = from + 1;
    while i < bytes.len() {
        let c = bytes[i];
        if backslash_escapes && c == b'\\' {
            i += 2;
        } else if c == close {
            if bytes.get(i + 1) == Some(&close) {
                i += 2;
            } else {
                return Ok(i + 1);
            }
        } else {
            i += 1;
        }
    }
    Err(LexError::UnclosedQuote)
}

/// Best-effort index after a quoted run opened at `from` with `close`, advancing to the end of `bytes` when unclosed.
pub fn skip_quoted_bytes(bytes: &[u8], from: usize, close: u8, backslash_escapes: bool) -> usize {
    quoted_end(bytes, from, close, backslash_escapes).unwrap_or(bytes.len())
}

/// A Postgres dollar-quote opener at `from` (`$$` or `$tag$`); `$1` is a parameter, not a quote.
pub fn dollar_tag(bytes: &[u8], from: usize) -> Option<&[u8]> {
    let rest = bytes.get(from + 1..)?;
    let len = rest.iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b >= 0x80).count();
    let valid_start = len == 0 || !rest[0].is_ascii_digit();
    (valid_start && rest.get(len) == Some(&b'$')).then(|| &bytes[from..from + len + 2])
}

/// The end of a dollar-quoted literal relative to its opening dollar, under this grammar.
pub fn dollar_quote_end(grammar: &GrammarProfile, tail: &str) -> Result<Option<usize>, LexError> {
    let bytes = tail.as_bytes();
    grammar.dollar_quote_tag(bytes).map(|tag| dollar_quoted_end(bytes, 0, tag)).transpose()
}

pub fn dollar_quoted_end(bytes: &[u8], from: usize, tag: &[u8]) -> std::result::Result<usize, LexError> {
    let body = from + tag.len();
    bytes[body..]
        .windows(tag.len())
        .position(|w| w == tag)
        .map(|p| body + p + tag.len())
        .ok_or(LexError::UnclosedDollarQuote)
}

/// One name part as written in a plan or filter, without its delimiters:
/// `[a]]b]` → `a]b`, `` `a``b` `` → ``a`b``, `"a""b"` → `a"b`.
pub fn clean_identifier(raw: &str) -> String {
    let raw = raw.trim();
    let inner = |open: char, close: char| {
        raw.strip_prefix(open)
            .and_then(|r| r.strip_suffix(close))
            .map(|r| r.replace(&format!("{close}{close}"), &close.to_string()))
    };
    inner('[', ']')
        .or_else(|| inner('`', '`'))
        .or_else(|| inner('"', '"'))
        .unwrap_or_else(|| raw.trim_matches(|c| c == '[' || c == ']' || c == '`' || c == '"').to_string())
}

/// Unquote a single or dotted SQL identifier (`[dbo].[orders]`, `"public"."user""s"`, `` `shop`.`items` ``),
/// preserving escaped quotes and dots inside quotes.
pub fn unquote_identifier(raw: &str) -> String {
    identifier_parts(raw)
        .map(|parts| parts.join("."))
        .unwrap_or_else(|| raw.split('.').map(clean_identifier).collect::<Vec<_>>().join("."))
}

/// Split a dotted identifier (`[db].[s].[t]`, `"s"."t"`, `s.t`) into unescaped parts while respecting quoted dots.
pub fn identifier_parts(value: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut quoted = None;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        part.push(c);
        if let Some(close) = quoted {
            if c == close {
                if chars.peek() == Some(&close) {
                    part.push(chars.next()?);
                } else {
                    quoted = None;
                }
            }
        } else {
            match c {
                '[' => quoted = Some(']'),
                '"' => quoted = Some('"'),
                '`' => quoted = Some('`'),
                '.' => {
                    part.pop();
                    parts.push(clean_identifier(&part));
                    part.clear();
                }
                _ => {}
            }
        }
    }
    if quoted.is_some() {
        return None;
    }
    parts.push(clean_identifier(&part));
    (!parts.iter().any(String::is_empty)).then_some(parts)
}

/// The text up to the parenthesis that closes the one just opened, skipping over quoted strings and delimited names.
pub fn balanced_parens(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut depth = 1i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = skip_quoted_bytes(bytes, i, bytes[i], false);
                continue;
            }
            b'[' => {
                i = skip_quoted_bytes(bytes, i, b']', false);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..i];
                }
            }
            _ => {}
        }
        i += 1;
    }
    text
}

/// Strip outer balanced parentheses and surrounding whitespace: `((a = 1))` → `a = 1`.
pub(crate) fn strip_outer_parens(mut text: &str) -> &str {
    loop {
        let s = text.trim();
        if s.starts_with('(') && s.ends_with(')') && balanced_parens(&s[1..]).len() == s.len() - 2 {
            text = &s[1..s.len() - 1];
        } else {
            return s;
        }
    }
}

/// The parts of a condition ANDed at its top level, outer parentheses removed:
/// `((a = 1) AND (b > 2 OR c < 3))` → `a = 1`, `b > 2 OR c < 3`.
/// Respects quoted strings (`'a and b'`), delimited identifiers (`[a and b]`) and `BETWEEN x AND y`.
pub fn split_top_level_and(text: &str) -> Vec<&str> {
    let text = strip_outer_parens(text);
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut between_pending = false;
    let mut i = 0;
    let boundary_before = |pos: usize| pos > 0 && (bytes[pos - 1].is_ascii_whitespace() || bytes[pos - 1] == b')');
    let boundary_after = |pos: usize| {
        pos < bytes.len()
            && (bytes[pos].is_ascii_whitespace() || matches!(bytes[pos], b'(' | b'[' | b'"' | b'`' | b'\''))
    };
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = skip_quoted_bytes(bytes, i, bytes[i], false);
                continue;
            }
            b'[' => {
                i = skip_quoted_bytes(bytes, i, b']', false);
                continue;
            }
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            _ if depth == 0
                && boundary_before(i)
                && bytes.get(i..i + 7).is_some_and(|w| w.eq_ignore_ascii_case(b"between"))
                && boundary_after(i + 7) =>
            {
                between_pending = true;
                i += 7;
                continue;
            }
            _ if depth == 0
                && boundary_before(i)
                && bytes.get(i..i + 3).is_some_and(|w| w.eq_ignore_ascii_case(b"and"))
                && boundary_after(i + 3) =>
            {
                if between_pending {
                    between_pending = false;
                    i += 3;
                    continue;
                }
                parts.push(strip_outer_parens(&text[start..i]));
                start = i + 3;
                i += 3;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(strip_outer_parens(&text[start..]));
    parts.into_iter().filter(|p| !p.is_empty()).collect()
}
