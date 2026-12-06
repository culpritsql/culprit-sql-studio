//! SQL literal, prose, and four-part identifier redaction across all engine dialects.
//!
//! Lexical scanning is shared with [`crate::sql::scanner`] so quoting, dollar-quoted strings, dialect escapes, and
//! MySQL `ANSI_QUOTES` mode agree with statement safety and fingerprinting.

use super::{
    block_comment_end,
    scanner::{
        RawSpan, ScanOptions, archive_dollar_quote_end, has_apparent_inner_block_opener, scan_spanned,
        skip_quoted_closed_bytes, skip_quoted_smart_bytes,
    },
};
use crate::dialect::{
    Backslash, DoubleQuote, GrammarProfile, HashLineComment, LineCommentEnd, LineCommentKind, SqlMode,
};

/// Query hints whose number tunes the plan (`OPTION (MAXDOP 1)`, `FAST 10`), not data: what a plan's reading of the
/// statement depends on, kept.
const HINTS_WITH_A_NUMBER: &[&str] = &["MAXDOP", "FAST", "MAXRECURSION", "QUERYTRACEON"];

/// Numbers inside these types' parentheses are sizes (`nvarchar(200)`, `decimal(12,2)`), not data.
pub const SIZED_TYPES: &[&str] = &[
    "char",
    "varchar",
    "nchar",
    "nvarchar",
    "binary",
    "varbinary",
    "decimal",
    "numeric",
    "float",
    "datetime2",
    "datetimeoffset",
    "time",
    "timestamp",
    "timestamptz",
    "varying",
    "bit",
    "interval",
];

pub(crate) fn double_quote_for(grammar: &GrammarProfile, ansi_quotes: bool) -> DoubleQuote {
    if grammar.ansi_quotes_sql_mode && ansi_quotes {
        DoubleQuote::Identifier
    } else if grammar.modes.iter().any(|mode| mode.double_quote == DoubleQuote::String) {
        DoubleQuote::String
    } else {
        grammar.default_double_quote
    }
}

/// Redact an accounted statement using the grammar supplied by the operation.
pub fn redact_sql_with_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_sql_for_grammar(text, grammar)
}

pub fn redact_sql_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_sql_in_mode_for_grammar(text, grammar, false)
}

pub fn redact_sql_in_mode_for_grammar(text: &str, grammar: &GrammarProfile, ansi_quotes: bool) -> String {
    redact(text, grammar, true, double_quote_for(grammar, ansi_quotes))
}

/// Prose that quotes SQL in `code spans` (a finding's summary, caveats, notes): the values inside the spans become
/// placeholders; the words around them stay as written, apostrophes included. Checks put every piece of SQL they quote
/// in a code span, the parameter values a plan was compiled for too.
pub fn redact_prose_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_prose_in_mode_for_grammar(text, grammar, false)
}

pub fn redact_prose_in_mode_for_grammar(text: &str, grammar: &GrammarProfile, ansi_quotes: bool) -> String {
    redact_prose_spans(text, grammar, ansi_quotes, false)
}

/// Keep existing code-span masking. An unmarked literal makes the whole label unfit to share.
pub fn redact_finding_label_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_prose_spans(text, grammar, false, true)
}

fn redact_prose_spans(text: &str, grammar: &GrammarProfile, ansi_quotes: bool, withhold_outer_literal: bool) -> String {
    let dq = double_quote_for(grammar, ansi_quotes);
    // Values first, wherever they are: a value can hold a backtick, which would end its code span early and leave the
    // values after it looking like prose.
    mask_prose_values(text, grammar, dq, withhold_outer_literal)
        .split('`')
        .enumerate()
        .map(
            |(i, part)| {
                if i % 2 == 1 { collapse_parameters(redact(part, grammar, true, dq)) } else { part.to_string() }
            },
        )
        .collect::<Vec<_>>()
        .join("`")
}

/// String literals and GUIDs anywhere in prose become placeholders. A quote right after a letter or digit is an
/// apostrophe (isn't, the plan's), unless that letter stands alone as a string prefix (`N'…'`, `E'…'`, `X'…'`,
/// `B'…'`). A literal that never closes hides the rest of the text: better a sentence lost than a value leaked.
fn mask_prose_values(
    text: &str,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
    withhold_outer_literal: bool,
) -> String {
    let bytes = text.as_bytes();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut out = String::with_capacity(text.len());
    let mut in_code_span = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');
        let prev = text[..i].chars().next_back();
        if ch == '`' {
            in_code_span = !in_code_span;
            out.push('`');
            i += 1;
            continue;
        }
        let opaque_len = if !ch.is_ascii() {
            grammar.unicode_quote(&text[i..]).map(|(_, len, _)| len)
        } else if in_code_span {
            grammar.parenthesized_parameter_end(&bytes[i..])
        } else {
            None
        };
        if let Some(len) = opaque_len {
            if withhold_outer_literal && !in_code_span {
                return "…".into();
            }
            out.push('…');
            i += len;
            continue;
        }
        if in_code_span
            && let Some((kind, end)) = grammar.line_comment(&text[i..], grammar.span_dash_comment)
            && (kind == LineCommentKind::Slash || grammar.line_comment_end == LineCommentEnd::Lf)
        {
            // A Markdown fence can end the SQL snippet before the physical line ends.
            let raw = &text[i..i + end];
            let comment = raw.split('`').next().unwrap_or(raw);
            mask_line_comment(&mut out, kind, comment);
            i += comment.len();
            continue;
        }
        if in_code_span && ch == '#' && grammar.hash_line_comment == HashLineComment::SpaceOrBang {
            let end = grammar.line_comment_body_end(&text[i..]);
            let raw = &text[i..i + end];
            let comment = raw.split('`').next().unwrap_or(raw);
            out.push('…');
            i += comment.len();
            continue;
        }
        if in_code_span && !grammar.nested_block_comments && text[i..].starts_with("/*") {
            let tail = &text[i..];
            let sql = tail.split('`').next().unwrap_or(tail);
            let end = block_comment_end(sql.as_bytes(), 0, grammar.nested_block_comments).ok();
            let raw = &sql[..end.unwrap_or(sql.len())];
            let body_end = if end.is_some() { raw.len() - 2 } else { raw.len() };
            mask_block_comment(&mut out, raw, &raw[2..body_end], end.is_some());
            i += raw.len();
            continue;
        }
        if (in_code_span || withhold_outer_literal) && double_quote == DoubleQuote::String && ch == '"' {
            if !in_code_span {
                return "…".into();
            }
            let (end, closed) = skip_quoted_smart_bytes(
                grammar,
                text,
                i,
                b'"',
                grammar.default_string_backslash_escapes,
                false,
                double_quote,
                true,
                in_code_span,
            );
            out.push_str("\"?\"");
            if !closed {
                return out;
            }
            i = end;
            continue;
        }
        if in_code_span && double_quote == DoubleQuote::Identifier && ch == '"' {
            let (end, closed) =
                skip_quoted_closed_bytes(text, i, b'"', grammar.double_quoted_identifier_backslash_escapes);
            if !closed {
                out.push('…');
                return out;
            }
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if in_code_span && grammar.accept_bracket_identifiers && ch == '[' {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b']', false);
            if !closed {
                out.push('…');
                return out;
            }
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if ch == '\'' {
            let prev2 = prev.and_then(|p| text[..i - p.len_utf8()].chars().next_back());
            let prefix = prev.is_some_and(|p| matches!(p.to_ascii_uppercase(), 'N' | 'E' | 'X' | 'B')) && !word(prev2);
            if !word(prev) || prefix {
                if withhold_outer_literal && !in_code_span {
                    return "…".into();
                }
                let is_e_quote = prev.is_some_and(|p| p.eq_ignore_ascii_case(&'E')) && prefix;
                let backslashes = grammar.default_string_backslash_escapes || is_e_quote;
                let (end, closed) = skip_quoted_smart_bytes(
                    grammar,
                    text,
                    i,
                    b'\'',
                    backslashes,
                    is_e_quote,
                    double_quote,
                    true,
                    in_code_span,
                );
                out.push_str("'?'");
                if !closed {
                    return out;
                }
                i = end;
                continue;
            }
        }
        if ch == '$'
            && let Some((len, closed)) = archive_dollar_quote_end(grammar, &text[i..])
        {
            if withhold_outer_literal && !in_code_span {
                return "…".into();
            }
            out.push_str("'?'");
            if !closed {
                return out;
            }
            i += len;
            continue;
        }
        if !word(prev) && is_guid(&text[i..]) {
            out.push('?');
            i += 36;
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// `text` starts with a GUID (8-4-4-4-12 hex digits) that isn't part of a longer word.
fn is_guid(text: &str) -> bool {
    text.len() >= 36
        && text.as_bytes()[..36].iter().enumerate().all(|(n, b)| match n {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        && !text.get(36..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// A list of parameters whose values are all placeholders now (`@p0 = N'?', @p1 = N'?', …`) says nothing past its
/// first item.
fn collapse_parameters(span: String) -> String {
    let items: Vec<&str> = span.split(", ").collect();
    let placeholder = |item: &str| {
        item.split_once(" = ").is_some_and(|(name, value)| {
            name.starts_with(['@', '$', ':']) && matches!(value, "?" | "(?)" | "'?'" | "N'?'" | "E'?'")
        })
    };
    if items.len() > 1 && items.iter().all(|i| placeholder(i)) { format!("{}, …", items[0]) } else { span }
}

pub fn redact_strings_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact(text, grammar, false, double_quote_for(grammar, false))
}

fn mask_line_comment(out: &mut String, kind: LineCommentKind, raw: &str) {
    out.push_str(match kind {
        LineCommentKind::Dash if raw.len() == 2 => "--",
        LineCommentKind::Dash => "-- …",
        LineCommentKind::Hash => "# …",
        LineCommentKind::Slash => "// …",
    });
}

fn mask_block_comment(out: &mut String, raw: &str, body: &str, closed: bool) {
    let safe_hint = closed
        && body.trim_start().starts_with('+')
        && !body.contains(['\'', '"', '$'])
        && !has_apparent_inner_block_opener(raw);
    if safe_hint || (closed && body.trim() == "culprit") {
        out.push_str(raw);
    } else {
        out.push_str("/* … */");
    }
}

struct RedactedRun {
    out: String,
    pieces: Vec<(usize, usize, usize, usize)>,
}

pub(crate) fn redact_backslash_modes(grammar: &GrammarProfile) -> [Option<Backslash>; 2] {
    let default = if grammar.default_string_backslash_escapes { Backslash::Escapes } else { Backslash::Literal };
    let other = match default {
        Backslash::Escapes => Backslash::Literal,
        Backslash::Literal => Backslash::Escapes,
    };
    let models_other = grammar.modes.iter().any(|mode| mode.backslash == other);
    // Engines whose default uses backslash escapes (as well as engines explicitly modeling both backslash modes)
    // must fail closed whenever literal-backslash and escape-backslash readings diverge.
    if models_other || grammar.default_string_backslash_escapes {
        [Some(default), Some(other)]
    } else {
        [Some(default), None]
    }
}

fn redact(text: &str, grammar: &GrammarProfile, numbers: bool, double_quote: DoubleQuote) -> String {
    let modes = redact_backslash_modes(grammar);
    let primary = redact_mode(text, grammar, numbers, SqlMode { backslash: modes[0].unwrap(), double_quote });
    let Some(alt_backslash) = modes[1] else {
        return primary.out;
    };
    let alternative = redact_mode(text, grammar, numbers, SqlMode { backslash: alt_backslash, double_quote });
    let mut common = 0usize;
    while common < primary.pieces.len() && common < alternative.pieces.len() {
        let p0 = primary.pieces[common];
        let p1 = alternative.pieces[common];
        if (p0.0, p0.1) == (p1.0, p1.1) && primary.out[p0.2..p0.3] == alternative.out[p1.2..p1.3] {
            common += 1;
        } else {
            break;
        }
    }
    if common == primary.pieces.len() && common == alternative.pieces.len() {
        return primary.out;
    }
    let prefix_end = if common == 0 { 0 } else { primary.pieces[common - 1].3 };
    let mut out = primary.out[..prefix_end].to_owned();
    if !out.ends_with('…') {
        out.push('…');
    }
    out
}

fn redact_mode(text: &str, grammar: &GrammarProfile, numbers: bool, mode: SqlMode) -> RedactedRun {
    let mut out = String::with_capacity(text.len());
    let mut pieces = Vec::new();
    // For each open parenthesis: whether it belongs to a sized type, so numbers in it are sizes.
    let mut parens: Vec<bool> = Vec::new();
    let mut last_word = String::new();
    let mut insert_has_payload = false;
    let mut first_backslash_quote_out: Option<usize> = None;
    let mut saw_unclosed_quote = false;

    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        let out_start = out.len();
        let mut keep_going = true;
        match span {
            RawSpan::Whitespace(ws) => out.push_str(ws),
            RawSpan::LineComment { raw, kind } => mask_line_comment(&mut out, kind, raw),
            RawSpan::OpaqueText(raw) => {
                debug_assert!(!raw.is_empty());
                out.push('…');
            }

            RawSpan::BlockComment { raw, body, closed } => mask_block_comment(&mut out, raw, body, closed),
            RawSpan::StringLiteral { quote: '"', body, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                } else if body.ends_with('\\') || body.contains("\\\"") {
                    first_backslash_quote_out.get_or_insert(out_start);
                }
                out.push_str("\"?\"");
                last_word.clear();
            }
            RawSpan::StringLiteral { body, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                } else if body.ends_with('\\') || body.contains("\\'") {
                    first_backslash_quote_out.get_or_insert(out_start);
                }
                // A pattern keeps where its wildcards are (`'%?%'`): that's its shape, not data, and a leading % is
                // what stops an index from being used.
                let chars_gt_1 = body.chars().nth(1).is_some();
                out.push('\'');
                if body.starts_with('%') {
                    out.push('%');
                }
                out.push('?');
                if chars_gt_1 && body.ends_with('%') {
                    out.push('%');
                }
                out.push('\'');
                last_word.clear();
            }
            RawSpan::QuotedIdentifier { raw, open, body, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    out.push('…');
                    last_word.clear();
                    keep_going = false;
                } else {
                    out.push_str(raw);
                    if open == '`' {
                        last_word.clear();
                    } else {
                        last_word.clear();
                        last_word.push_str(body);
                    }
                }
            }
            RawSpan::DollarString { closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                }
                out.push_str("'?'");
                last_word.clear();
            }
            RawSpan::Placeholder(raw) | RawSpan::Marker(raw) => {
                out.push_str(raw);
                last_word.clear();
            }
            RawSpan::Number(raw) => {
                let hint = HINTS_WITH_A_NUMBER.iter().any(|h| h.eq_ignore_ascii_case(&last_word));
                if numbers && !parens.last().copied().unwrap_or(false) && !hint {
                    out.push('?');
                } else {
                    out.push_str(raw);
                }
            }
            RawSpan::Word(word) => {
                last_word.clear();
                last_word.push_str(word);
                out.push_str(word);
                if grammar.insert_format_has_raw_payload && parens.is_empty() {
                    insert_has_payload |= last_word.eq_ignore_ascii_case("insert");
                    if insert_has_payload && last_word.eq_ignore_ascii_case("format") {
                        // Raw input following INSERT FORMAT is not SQL and can contain unquoted application data.
                        out.push_str(" …");
                        keep_going = false;
                    }
                }
            }
            RawSpan::Semicolon => {
                last_word.clear();
                out.push(';');
            }
            RawSpan::Punct("(") => {
                parens.push(SIZED_TYPES.iter().any(|t| t.eq_ignore_ascii_case(&last_word)));
                out.push('(');
                last_word.clear();
            }
            RawSpan::Punct(")") => {
                parens.pop();
                out.push(')');
            }
            RawSpan::Punct(",") => out.push(','),
            RawSpan::Punct("::") => out.push_str("::"),
            RawSpan::Punct(other) => {
                last_word.clear();
                out.push_str(other);
            }
        }
        pieces.push((start, end, out_start, out.len()));
        keep_going
    });

    if saw_unclosed_quote && let Some(at) = first_backslash_quote_out {
        out.truncate(at);
        if !out.ends_with('…') {
            out.push('…');
        }
        pieces.retain(|piece| piece.3 <= at);
        pieces.push((text.len(), text.len(), at, out.len()));
    }
    RedactedRun { out, pieces }
}

/// SQL Server names columns in plans as `[database].[schema].[table].[column]`. Drop the database part, so an export
/// doesn't name the database and plans from two environments read the same.
pub fn strip_database(text: &str) -> String {
    strip_parts(text, 3)
}

pub fn strip_parts(text: &str, keep: usize) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'[' || (i > 0 && (bytes[i - 1] == b'.' || bytes[i - 1] == b']')) {
            let ch = text[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Up to four bracketed parts joined by dots.
        let mut parts = Vec::new();
        let mut j = i;
        while j < bytes.len() && bytes[j] == b'[' && parts.len() < 4 {
            let (end, _) = skip_quoted_closed_bytes(text, j, b']', false);
            parts.push((j, end));
            if bytes.get(end) == Some(&b'.') && bytes.get(end + 1) == Some(&b'[') {
                j = end + 1;
            } else {
                break;
            }
        }
        let from = if parts.len() > keep { parts[parts.len() - keep].0 } else { i };
        let to = parts.last().map_or(i + 1, |p| p.1);
        out.push_str(&text[from..to]);
        i = to;
    }
    out
}

/// Redact literal values in a partition bound expression (`FOR VALUES IN ('tenant_a', 'tenant_b')`) while keeping
/// `DEFAULT`, `MAXVALUE`, and ISO date/timestamp range bounds (`'2026-10-01'`) so partition expiry checks still work
/// on shared snapshots.
pub fn redact_partition_bound_for_grammar(bound: &str, grammar: &GrammarProfile) -> String {
    if bound.eq_ignore_ascii_case("default") || bound.eq_ignore_ascii_case("maxvalue") {
        return bound.to_string();
    }
    let mut dates: Vec<String> = Vec::new();
    let mut masked = String::with_capacity(bound.len());
    let mut rest = bound;
    while let Some(open) = rest.find('\'') {
        masked.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = find_closing_single_quote(after_open) {
            let candidate = &after_open[..close];
            if is_iso_date_or_timestamp(candidate) {
                let idx = dates.len();
                dates.push(format!("'{candidate}'"));
                masked.push_str(&format!("__culprit_date_{idx}__"));
            } else {
                masked.push_str(&rest[open..open + 1 + close + 1]);
            }
            rest = &after_open[close + 1..];
            continue;
        }
        masked.push_str(&rest[open..]);
        rest = "";
        break;
    }
    masked.push_str(rest);
    let mut redacted = redact_sql_for_grammar(&masked, grammar);
    for (idx, date_lit) in dates.iter().enumerate() {
        redacted = redacted.replace(&format!("__culprit_date_{idx}__"), date_lit);
    }
    redacted
}

fn find_closing_single_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_iso_date_or_timestamp(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 10 || trimmed.len() > 35 {
        return false;
    }
    let b = trimmed.as_bytes();
    let is_ymd = b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[5].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7] == b'-'
        && b[8].is_ascii_digit()
        && b[9].is_ascii_digit();
    if !is_ymd {
        return false;
    }
    if trimmed.len() == 10 {
        crate::format::epoch_seconds(&format!("{trimmed}T00:00:00Z")).is_some()
    } else {
        crate::format::epoch_seconds(trimmed).is_some()
    }
}
