//! Token boundary primitives shared by the lexer and identifier readers.

use crate::dialect::GrammarProfile;
use crate::error_detail::LexError;

pub fn escape_string_end(text: &str, from: usize, grammar: &GrammarProfile) -> Result<usize, LexError> {
    let mut end = quoted_end(text.as_bytes(), from, b'\'', true)?;
    while let Some(next_quote) = grammar.escape_string_continuation(&text[end..]) {
        end = quoted_end(text.as_bytes(), end + next_quote, b'\'', true)?;
    }
    Ok(end)
}

/// Whitespace, controls and format characters outside ASCII: invisible, and lexed differently by different servers.
pub fn invisible(ch: char) -> bool {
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

pub fn is_word_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'@' || c >= 0x80
}

pub fn is_word_part(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c == b'@' || c == b'#' || c >= 0x80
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
            i += 1;
            if i < bytes.len() {
                i += 1;
                while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
                    i += 1;
                }
            }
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
