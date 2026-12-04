//! Low-level SQL lexical scanning across engine quoting and comment modes, shared by statement safety,

//! static predicate matching, and plan predicate inspection.

pub(crate) use crate::dialect::{DoubleQuote, SqlToken as Token};
pub use culprit_model::dialect::lexical::{
    clean_identifier, dollar_quote_end, dollar_quoted_end, dollar_tag, escape_string_end, identifier_parts, invisible,
    is_word_part, is_word_start, quoted_end, skip_quoted_bytes, unquote_identifier,
};
use std::ops::Range;

use crate::dialect::{Backslash, GrammarProfile, SqlMode as Mode};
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
