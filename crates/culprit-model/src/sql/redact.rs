//! SQL literal, prose, and four-part identifier redaction across all engine dialects.
//!
//! Lexical scanning is shared with [`crate::sql::scanner`] so quoting, dollar-quoted strings, dialect escapes, and
//! MySQL `ANSI_QUOTES` mode agree with statement safety and fingerprinting.

use super::scanner::{
    ProseSpan, RawSpan, ScanOptions, has_apparent_inner_block_opener, scan_prose, scan_spanned,
    skip_quoted_closed_bytes,
};
use crate::dialect::{Backslash, DoubleQuote, GrammarProfile, LineCommentKind, SqlMode};

/// Maximum byte length accepted by statement, prose, and partition-bound redaction before failing closed.
pub const MAX_REDACT_INPUT_BYTES: usize = crate::plan::MAX_PLAN_BYTES;

/// Maximum integer size/precision kept inside a typed `SIZED_TYPES` specification (`nvarchar(4000)`, `decimal(12,2)`).
const MAX_SIZED_TYPE_ARG: u32 = 65_535;

/// Maximum integer argument kept for numeric hints inside an `OPTION (...)` clause (`MAXDOP 1`, `FAST 10`).
const MAX_HINT_NUMBER: u32 = 65_535;

/// Query hints whose number tunes the plan inside `OPTION (...)`, not data.
const HINTS_WITH_A_NUMBER: &[&str] = &["MAXDOP", "FAST", "MAXRECURSION", "QUERYTRACEON"];

/// Structural optimizer hints allowed inside `/*+ ... */` comments; all value-bearing or unknown hints fail closed.
const SAFE_OPTIMIZER_HINTS: &[&str] = &[
    "BKA",
    "NO_BKA",
    "BNL",
    "NO_BNL",
    "DERIVED_CONDITION_PUSHDOWN",
    "NO_DERIVED_CONDITION_PUSHDOWN",
    "GROUP_INDEX",
    "NO_GROUP_INDEX",
    "HASH_JOIN",
    "NO_HASH_JOIN",
    "ICP",
    "NO_ICP",
    "INDEX",
    "NO_INDEX",
    "INDEX_MERGE",
    "NO_INDEX_MERGE",
    "JOIN_FIXED_ORDER",
    "JOIN_ORDER",
    "JOIN_PREFIX",
    "JOIN_SUFFIX",
    "MAX_EXECUTION_TIME",
    "MERGE",
    "NO_MERGE",
    "MRR",
    "NO_MRR",
    "NO_RANGE_OPTIMIZATION",
    "ORDER_INDEX",
    "NO_ORDER_INDEX",
    "QB_NAME",
    "SEMIJOIN",
    "NO_SEMIJOIN",
    "SKIP_SCAN",
    "NO_SKIP_SCAN",
    "SUBQUERY",
    "SeqScan",
    "TidScan",
    "IndexScan",
    "IndexOnlyScan",
    "BitmapScan",
    "NoSeqScan",
    "NoTidScan",
    "NoIndexScan",
    "NoIndexOnlyScan",
    "NoBitmapScan",
    "NestLoop",
    "HashJoin",
    "MergeJoin",
    "NoNestLoop",
    "NoHashJoin",
    "NoMergeJoin",
    "Leading",
    "Memoize",
    "NoMemoize",
    "Rows",
    "Parallel",
];

/// Sized type names that also exist as scalar SQL functions and therefore only keep sizes in explicit type positions.
const FUNCTION_COLLIDING_SIZED_TYPES: &[&str] = &["char", "time", "timestamp", "interval", "float", "binary", "bit"];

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

pub(crate) fn double_quote_for(grammar: &GrammarProfile, _ansi_quotes: bool) -> DoubleQuote {
    if grammar.modes.iter().any(|mode| mode.double_quote == DoubleQuote::String) {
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
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
    let dq = double_quote_for(grammar, ansi_quotes);
    let mut out = String::with_capacity(text.len());
    let mut withheld = false;
    scan_prose(text, grammar, dq, |_start, end, span| match span {
        ProseSpan::Plain(chunk) => {
            out.push_str(chunk);
            Some(end)
        }
        ProseSpan::CodeFence { fence, content_start } => {
            out.push_str(fence);
            match redact_code_span(&text[content_start..], fence.len(), grammar, dq) {
                CodeSpanResult::Closed { text: span_text, consumed_until_backtick } => {
                    out.push_str(&collapse_parameters(span_text));
                    out.push_str(fence);
                    Some(content_start + consumed_until_backtick + fence.len())
                }
                CodeSpanResult::FailClosedToEof(span_text) => {
                    out.push_str(&span_text);
                    None
                }
            }
        }
        ProseSpan::UnicodeQuote => {
            if withhold_outer_literal {
                withheld = true;
                return None;
            }
            out.push('…');
            Some(end)
        }
        ProseSpan::OuterString { quote, is_e_quote, quote_start } => {
            if withhold_outer_literal {
                withheld = true;
                return None;
            }
            let placeholder = if quote == '"' { "\"?\"" } else { "'?'" };
            match scan_outer_quote(text, quote, quote_start, is_e_quote, grammar, dq) {
                Some(literal_end) => {
                    out.push_str(placeholder);
                    Some(literal_end)
                }
                None => {
                    out.push_str(placeholder);
                    None
                }
            }
        }
        ProseSpan::DollarString { closed } => {
            if withhold_outer_literal {
                withheld = true;
                return None;
            }
            out.push_str("'?'");
            closed.then_some(end)
        }
        ProseSpan::Guid => {
            out.push('?');
            Some(end)
        }
    });
    if withheld { "…".into() } else { out }
}

enum CodeSpanResult {
    Closed { text: String, consumed_until_backtick: usize },
    FailClosedToEof(String),
}

fn redact_code_span(
    tail: &str,
    fence_len: usize,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
) -> CodeSpanResult {
    let modes = redact_backslash_modes(grammar);
    let primary =
        redact_mode(tail, grammar, true, SqlMode { backslash: modes[0].unwrap(), double_quote }, fence_len, false);
    let Some(alt_backslash) = modes[1] else {
        return match primary.closed_backtick {
            Some(at) if !primary.unclosed_or_cutoff => {
                CodeSpanResult::Closed { text: primary.out, consumed_until_backtick: at }
            }
            _ => CodeSpanResult::FailClosedToEof(primary.out),
        };
    };
    let alternative =
        redact_mode(tail, grammar, true, SqlMode { backslash: alt_backslash, double_quote }, fence_len, false);
    let common = common_piece_prefix(&primary, &alternative);
    let all_pieces_match = common == primary.pieces.len() && common == alternative.pieces.len();
    if all_pieces_match
        && primary.closed_backtick == alternative.closed_backtick
        && !primary.unclosed_or_cutoff
        && !alternative.unclosed_or_cutoff
        && let Some(at) = primary.closed_backtick
    {
        return CodeSpanResult::Closed { text: primary.out, consumed_until_backtick: at };
    }
    if all_pieces_match && primary.closed_backtick.is_none() && alternative.closed_backtick.is_none() {
        return CodeSpanResult::FailClosedToEof(primary.out);
    }
    let prefix_end = if common == 0 { 0 } else { primary.pieces[common - 1].3 };
    let mut out = primary.out[..prefix_end].to_owned();
    if !out.ends_with('…') {
        out.push('…');
    }
    CodeSpanResult::FailClosedToEof(out)
}

fn scan_outer_quote(
    text: &str,
    quote: char,
    quote_pos: usize,
    is_e_quote: bool,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
) -> Option<usize> {
    let scan_from = if is_e_quote { quote_pos - 1 } else { quote_pos };
    let slice = &text[scan_from..];
    let modes = redact_backslash_modes(grammar);
    let read_end = |backslash: Backslash| -> Option<usize> {
        let mut found = None;
        scan_spanned(
            slice,
            ScanOptions::for_redact_mode(grammar, SqlMode { backslash, double_quote }),
            |_, end, span| match span {
                RawSpan::StringLiteral { quote: q, closed: true, .. } if q == quote => {
                    found = Some(scan_from + end);
                    false
                }
                RawSpan::StringLiteral { closed: false, .. } => false,
                RawSpan::Word(_) if is_e_quote => true,
                _ => false,
            },
        );
        found
    };
    let first = read_end(modes[0]?)?;
    if let Some(alt) = modes[1] {
        let second = read_end(alt)?;
        if first != second {
            return None;
        }
    }
    Some(first)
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

fn mask_block_comment(out: &mut String, raw: &str, body: &str, closed: bool, grammar: &GrammarProfile, mode: SqlMode) {
    if closed && body.trim() == "culprit" {
        out.push_str(raw);
        return;
    }
    if closed
        && body.starts_with('+')
        && !has_apparent_inner_block_opener(raw)
        && let Some(masked) = redact_hint_body(&body[1..], grammar, mode)
    {
        out.push_str("/*+");
        out.push_str(&masked);
        out.push_str("*/");
        return;
    }
    out.push_str("/* … */");
}

fn redact_hint_body(hint: &str, grammar: &GrammarProfile, mode: SqlMode) -> Option<String> {
    let mut out = String::with_capacity(hint.len());
    let mut paren_depth = 0usize;
    let mut saw_hint_name = false;
    let mut safe = true;
    scan_spanned(
        hint,
        ScanOptions::for_redact_mode(grammar, SqlMode { backslash: mode.backslash, double_quote: DoubleQuote::String }),
        |_, _, span| {
            match span {
                RawSpan::Whitespace(ws) => out.push_str(ws),
                RawSpan::Word(word) if paren_depth == 0 => {
                    if SAFE_OPTIMIZER_HINTS.iter().any(|allowed| allowed.eq_ignore_ascii_case(word)) {
                        out.push_str(word);
                        saw_hint_name = true;
                    } else {
                        safe = false;
                        return false;
                    }
                }
                RawSpan::Punct("(") if paren_depth == 0 && saw_hint_name => {
                    paren_depth = 1;
                    out.push('(');
                }
                RawSpan::Punct(")") if paren_depth == 1 => {
                    paren_depth = 0;
                    saw_hint_name = false;
                    out.push(')');
                }
                RawSpan::Word(word) if paren_depth == 1 => {
                    if is_boolean_or_null_word(word) || is_unquoted_hex_hash(word) {
                        out.push('?');
                    } else {
                        out.push_str(word);
                    }
                }
                RawSpan::Number(_) | RawSpan::Guid(_) if paren_depth == 1 => {
                    out.push('?');
                }
                RawSpan::Marker(marker) if paren_depth == 1 && marker.starts_with('@') => {
                    out.push_str(marker);
                }
                RawSpan::Punct(p) if paren_depth == 1 && matches!(p, "," | ".") => {
                    out.push_str(p);
                }
                _ => {
                    safe = false;
                    return false;
                }
            }
            true
        },
    );
    (safe && paren_depth == 0).then_some(out)
}

fn is_boolean_or_null_word(word: &str) -> bool {
    ["true", "false", "null"].iter().any(|lit| word.eq_ignore_ascii_case(lit))
}

fn is_unquoted_hex_hash(word: &str) -> bool {
    word.len() >= 16 && word.bytes().all(|b| b.is_ascii_hexdigit()) && word.bytes().any(|b| b.is_ascii_digit())
}

fn is_safe_setting_keyword(word: &str) -> bool {
    ["on", "off", "default"].iter().any(|kw| word.eq_ignore_ascii_case(kw))
}

fn is_bare_type_size(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().all(|b| b.is_ascii_digit())
        && raw.parse::<u32>().is_ok_and(|n| n <= MAX_SIZED_TYPE_ARG)
}

struct BufferedSpan {
    start: usize,
    end: usize,
    text: String,
    is_size_number: bool,
}

struct SizedTypeBuffer {
    spans: Vec<BufferedSpan>,
    num_count: u8,
    expecting_num: bool,
}

impl SizedTypeBuffer {
    fn new() -> Self {
        Self { spans: Vec::new(), num_count: 0, expecting_num: true }
    }
}

enum ParenKind {
    Normal,
    Cast,
    OptionClause,
    ConvertFirstArg,
    PragmaArgs,
    SizedType(SizedTypeBuffer),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatementLead {
    None,
    Copy { saw_from: bool, saw_stdin: bool },
    Set,
    Pragma,
    Ddl,
    Other,
}

fn flush_sized_buffer(
    buf: SizedTypeBuffer,
    keep_numbers: bool,
    out: &mut String,
    pieces: &mut Vec<(usize, usize, usize, usize)>,
) {
    for item in buf.spans {
        let out_start = out.len();
        if item.is_size_number && !keep_numbers {
            out.push('?');
        } else {
            out.push_str(&item.text);
        }
        pieces.push((item.start, item.end, out_start, out.len()));
    }
}

struct RedactedRun {
    out: String,
    pieces: Vec<(usize, usize, usize, usize)>,
    closed_backtick: Option<usize>,
    unclosed_or_cutoff: bool,
}

fn common_piece_prefix(primary: &RedactedRun, alternative: &RedactedRun) -> usize {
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
    common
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
    redact_inner(text, grammar, numbers, double_quote, false)
}

fn redact_inner(
    text: &str,
    grammar: &GrammarProfile,
    numbers: bool,
    double_quote: DoubleQuote,
    preserve_iso_dates: bool,
) -> String {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
    let modes = redact_backslash_modes(grammar);
    let primary = redact_mode(
        text,
        grammar,
        numbers,
        SqlMode { backslash: modes[0].unwrap(), double_quote },
        0,
        preserve_iso_dates,
    );
    let Some(alt_backslash) = modes[1] else {
        return primary.out;
    };
    let alternative =
        redact_mode(text, grammar, numbers, SqlMode { backslash: alt_backslash, double_quote }, 0, preserve_iso_dates);
    let common = common_piece_prefix(&primary, &alternative);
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

fn redact_mode(
    text: &str,
    grammar: &GrammarProfile,
    numbers: bool,
    mode: SqlMode,
    stop_at_backtick_run: usize,
    preserve_iso_dates: bool,
) -> RedactedRun {
    let mut out = String::with_capacity(text.len());
    let mut pieces = Vec::new();
    let mut parens: Vec<ParenKind> = Vec::new();
    let mut last_word = String::new();
    let mut last_word_is_sized_type = false;
    let mut last_word_can_open_option_clause = false;
    let mut prev_allows_option_clause = false;
    let mut after_explicit_type_intro = false;
    let mut prev_token_allows_ddl_type = false;
    let mut prev_was_dot = false;
    let mut saw_any_token = false;
    let mut stmt_lead = StatementLead::None;
    let mut in_settings_clause = false;
    let mut expect_setting_value = false;
    let mut insert_has_payload = false;
    let mut first_backslash_quote_out: Option<usize> = None;
    let mut saw_unclosed_quote = false;
    let mut unclosed_or_cutoff = false;
    let mut closed_backtick = None;

    let options = if stop_at_backtick_run > 0 {
        ScanOptions::for_redact_mode(grammar, mode).stop_at_backtick_run(stop_at_backtick_run)
    } else {
        ScanOptions::for_redact_mode(grammar, mode)
    };
    scan_spanned(text, options, |start, end, span| {
        if stop_at_backtick_run > 0
            && matches!(span, RawSpan::Punct(p) if p.len() == stop_at_backtick_run && p.bytes().all(|b| b == b'`'))
        {
            closed_backtick = Some(start);
            return false;
        }
        if matches!(parens.last(), Some(ParenKind::SizedType(_))) {
            match span {
                RawSpan::Whitespace(ws) => {
                    if let Some(ParenKind::SizedType(buf)) = parens.last_mut() {
                        buf.spans.push(BufferedSpan { start, end, text: ws.to_owned(), is_size_number: false });
                    }
                    return true;
                }
                RawSpan::Number(raw) if is_bare_type_size(raw) => {
                    let accepted = if let Some(ParenKind::SizedType(buf)) = parens.last_mut()
                        && buf.expecting_num
                        && buf.num_count < 2
                    {
                        buf.spans.push(BufferedSpan { start, end, text: raw.to_owned(), is_size_number: true });
                        buf.num_count += 1;
                        buf.expecting_num = false;
                        true
                    } else {
                        false
                    };
                    if accepted {
                        return true;
                    }
                }
                RawSpan::Punct(",") => {
                    let accepted = if let Some(ParenKind::SizedType(buf)) = parens.last_mut()
                        && !buf.expecting_num
                        && buf.num_count == 1
                    {
                        buf.spans.push(BufferedSpan { start, end, text: ",".to_owned(), is_size_number: false });
                        buf.expecting_num = true;
                        true
                    } else {
                        false
                    };
                    if accepted {
                        return true;
                    }
                }
                RawSpan::Word(word) if word.eq_ignore_ascii_case("max") => {
                    let accepted = if let Some(ParenKind::SizedType(buf)) = parens.last_mut()
                        && buf.expecting_num
                        && buf.num_count == 0
                    {
                        buf.spans.push(BufferedSpan { start, end, text: word.to_owned(), is_size_number: false });
                        buf.expecting_num = false;
                        true
                    } else {
                        false
                    };
                    if accepted {
                        return true;
                    }
                }
                RawSpan::Punct(")") => {
                    if let Some(ParenKind::SizedType(buf)) = parens.pop() {
                        let keep = !buf.expecting_num;
                        flush_sized_buffer(buf, keep, &mut out, &mut pieces);
                    }
                    let out_start = out.len();
                    out.push(')');
                    pieces.push((start, end, out_start, out.len()));
                    last_word.clear();
                    last_word_is_sized_type = false;
                    last_word_can_open_option_clause = false;
                    prev_allows_option_clause = true;
                    after_explicit_type_intro = false;
                    prev_token_allows_ddl_type = false;
                    prev_was_dot = false;
                    return true;
                }
                _ => {}
            }
            // Anything else inside a candidate sized-type paren invalidates it: flush buffered digits as `?`.
            if let Some(ParenKind::SizedType(buf)) = parens.pop() {
                flush_sized_buffer(buf, false, &mut out, &mut pieces);
                parens.push(ParenKind::Normal);
            }
        }

        let out_start = out.len();
        let mut keep_going = true;
        match span {
            RawSpan::Whitespace(ws) => {
                if matches!(stmt_lead, StatementLead::Copy { saw_stdin: true, .. })
                    && parens.is_empty()
                    && let Some(nl) = ws.find(['\n', '\r'])
                {
                    let nl_end = if ws.as_bytes().get(nl) == Some(&b'\r') && ws.as_bytes().get(nl + 1) == Some(&b'\n') {
                        nl + 2
                    } else {
                        nl + 1
                    };
                    out.push_str(&ws[..nl_end]);
                    if !text[start + nl_end..].trim().is_empty() {
                        out.push('…');
                    }
                    unclosed_or_cutoff = true;
                    keep_going = false;
                } else {
                    out.push_str(ws);
                }
            }
            RawSpan::LineComment { raw, kind } => mask_line_comment(&mut out, kind, raw),
            RawSpan::OpaqueText(raw) => {
                debug_assert!(!raw.is_empty());
                out.push('…');
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::BlockComment { raw, body, closed } => {
                mask_block_comment(&mut out, raw, body, closed, grammar, mode);
                if !closed {
                    unclosed_or_cutoff = true;
                    keep_going = false;
                }
            }
            RawSpan::StringLiteral { quote: '"', body, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                } else if body.ends_with('\\') || body.contains("\\\"") {
                    first_backslash_quote_out.get_or_insert(out_start);
                }
                out.push_str("\"?\"");
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::StringLiteral { raw, body, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                } else if body.ends_with('\\') || body.contains("\\'") {
                    first_backslash_quote_out.get_or_insert(out_start);
                }
                if preserve_iso_dates && closed && is_exact_iso_date_or_timestamp(body) {
                    out.push_str(raw);
                } else {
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
                }
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::QuotedIdentifier { raw, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                    out.push('…');
                    keep_going = false;
                } else {
                    out.push_str(raw);
                }
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = stmt_lead == StatementLead::Ddl;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::DollarString { closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                }
                out.push_str("'?'");
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Placeholder(raw) | RawSpan::Marker(raw) => {
                out.push_str(raw);
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = raw.starts_with('@');
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Guid(_) => {
                out.push('?');
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Number(raw) => {
                let in_option = matches!(parens.last(), Some(ParenKind::OptionClause));
                let hint = in_option
                    && HINTS_WITH_A_NUMBER.iter().any(|h| h.eq_ignore_ascii_case(&last_word))
                    && raw.bytes().all(|b| b.is_ascii_digit())
                    && raw.parse::<u32>().is_ok_and(|n| n <= MAX_HINT_NUMBER);
                if numbers && !hint {
                    out.push('?');
                } else {
                    out.push_str(raw);
                }
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Word(word) => {
                if stmt_lead == StatementLead::None && parens.is_empty() {
                    stmt_lead = if word.eq_ignore_ascii_case("copy") {
                        StatementLead::Copy { saw_from: false, saw_stdin: false }
                    } else if word.eq_ignore_ascii_case("set") {
                        StatementLead::Set
                    } else if word.eq_ignore_ascii_case("pragma") {
                        StatementLead::Pragma
                    } else if word.eq_ignore_ascii_case("create") || word.eq_ignore_ascii_case("alter") {
                        StatementLead::Ddl
                    } else {
                        StatementLead::Other
                    };
                } else if stmt_lead == StatementLead::Ddl
                    && !matches!(parens.last(), Some(ParenKind::Cast))
                    && ["view", "as", "select", "with", "values", "from", "where", "begin", "return"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw))
                {
                    stmt_lead = StatementLead::Other;
                    prev_token_allows_ddl_type = false;
                } else if let StatementLead::Copy { saw_from, saw_stdin } = &mut stmt_lead
                    && parens.is_empty()
                {
                    if word.eq_ignore_ascii_case("from") {
                        *saw_from = true;
                    } else if *saw_from && word.eq_ignore_ascii_case("stdin") {
                        *saw_stdin = true;
                    }
                }

                if parens.is_empty()
                    && word.eq_ignore_ascii_case("settings")
                    && !prev_was_dot
                    && !["from", "join", "into", "update", "table", "view", "on"]
                        .iter()
                        .any(|kw| last_word.eq_ignore_ascii_case(kw))
                {
                    in_settings_clause = true;
                    expect_setting_value = false;
                } else if in_settings_clause
                    && parens.is_empty()
                    && !expect_setting_value
                    && ["format", "union", "intersect", "except", "select", "into"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw))
                {
                    in_settings_clause = false;
                }

                let in_pragma_args = parens.iter().any(|p| matches!(p, ParenKind::PragmaArgs));
                let is_setting_rhs = (expect_setting_value || in_pragma_args) && !is_safe_setting_keyword(word);
                let mask_word =
                    numbers && (is_boolean_or_null_word(word) || is_unquoted_hex_hash(word) || is_setting_rhs);
                if mask_word {
                    out.push('?');
                } else {
                    out.push_str(word);
                }

                let in_convert_first = matches!(parens.last(), Some(ParenKind::ConvertFirstArg));
                let is_sized_name = SIZED_TYPES.iter().any(|t| t.eq_ignore_ascii_case(word));
                let is_func_colliding = FUNCTION_COLLIDING_SIZED_TYPES.iter().any(|t| t.eq_ignore_ascii_case(word));
                let explicit_type_pos = after_explicit_type_intro || in_convert_first;
                let standalone_type_pos = !saw_any_token && !is_func_colliding;
                let ddl_type_pos = prev_token_allows_ddl_type;
                last_word_is_sized_type = is_sized_name && (explicit_type_pos || standalone_type_pos || ddl_type_pos);

                if matches!(stmt_lead, StatementLead::Set) && parens.is_empty() && word.eq_ignore_ascii_case("to") {
                    expect_setting_value = true;
                }

                let in_cast = matches!(parens.last(), Some(ParenKind::Cast));
                after_explicit_type_intro = ["type", "returns"].iter().any(|kw| word.eq_ignore_ascii_case(kw))
                    || (in_cast && word.eq_ignore_ascii_case("as"))
                    || (after_explicit_type_intro && word.eq_ignore_ascii_case("character"));
                prev_token_allows_ddl_type = stmt_lead == StatementLead::Ddl
                    && !["create", "alter", "table", "column", "add", "as", "default", "constraint", "primary", "key"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw));
                last_word_can_open_option_clause =
                    parens.is_empty() && prev_allows_option_clause && word.eq_ignore_ascii_case("option");
                prev_allows_option_clause = ![
                    "select", "distinct", "all", "where", "and", "or", "not", "case", "when", "then", "else", "on",
                    "set", "values", "from", "join", "into", "update", "delete", "return", "as", "by", "having", "in",
                    "like", "is", "between", "option",
                ]
                .iter()
                .any(|kw| word.eq_ignore_ascii_case(kw));
                prev_was_dot = false;
                saw_any_token = true;

                last_word.clear();
                last_word.push_str(word);
                if grammar.insert_format_has_raw_payload && parens.is_empty() {
                    insert_has_payload |= last_word.eq_ignore_ascii_case("insert");
                    if insert_has_payload && last_word.eq_ignore_ascii_case("format") {
                        // Raw input following INSERT FORMAT is not SQL and can contain unquoted application data.
                        out.push_str(" …");
                        unclosed_or_cutoff = true;
                        keep_going = false;
                    }
                }
            }
            RawSpan::Semicolon => {
                out.push(';');
                if matches!(stmt_lead, StatementLead::Copy { saw_stdin: true, .. }) && !text[end..].trim().is_empty() {
                    out.push_str(" …");
                    unclosed_or_cutoff = true;
                    keep_going = false;
                }
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = false;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                stmt_lead = StatementLead::None;
                in_settings_clause = false;
                expect_setting_value = false;
                insert_has_payload = false;
                saw_any_token = true;
            }
            RawSpan::Punct("(") => {
                let kind = if numbers && last_word_is_sized_type {
                    ParenKind::SizedType(SizedTypeBuffer::new())
                } else if last_word_can_open_option_clause {
                    ParenKind::OptionClause
                } else if ["cast", "try_cast"].iter().any(|f| last_word.eq_ignore_ascii_case(f)) {
                    ParenKind::Cast
                } else if ["convert", "convert_implicit", "try_convert"]
                    .iter()
                    .any(|f| last_word.eq_ignore_ascii_case(f))
                {
                    ParenKind::ConvertFirstArg
                } else if stmt_lead == StatementLead::Pragma && parens.is_empty() {
                    ParenKind::PragmaArgs
                } else {
                    ParenKind::Normal
                };
                parens.push(kind);
                out.push('(');
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = false;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Punct(")") => {
                parens.pop();
                out.push(')');
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = true;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Punct(",") => {
                out.push(',');
                if matches!(parens.last(), Some(ParenKind::ConvertFirstArg)) {
                    *parens.last_mut().unwrap() = ParenKind::Normal;
                }
                if parens.is_empty() {
                    expect_setting_value = false;
                }
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = false;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Punct("::") => {
                out.push_str("::");
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = false;
                after_explicit_type_intro = true;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Punct("=") => {
                out.push('=');
                if (matches!(stmt_lead, StatementLead::Set | StatementLead::Pragma) || in_settings_clause)
                    && parens.is_empty()
                {
                    expect_setting_value = true;
                }
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = false;
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                prev_was_dot = false;
                saw_any_token = true;
            }
            RawSpan::Punct(other) => {
                out.push_str(other);
                prev_was_dot = other == ".";
                last_word.clear();
                last_word_is_sized_type = false;
                last_word_can_open_option_clause = false;
                prev_allows_option_clause = other == "*";
                after_explicit_type_intro = false;
                prev_token_allows_ddl_type = false;
                saw_any_token = true;
            }
        }
        pieces.push((start, end, out_start, out.len()));
        keep_going
    });

    for paren in parens.into_iter().rev() {
        if let ParenKind::SizedType(buf) = paren {
            flush_sized_buffer(buf, false, &mut out, &mut pieces);
        }
    }

    if saw_unclosed_quote && let Some(at) = first_backslash_quote_out {
        out.truncate(at);
        if !out.ends_with('…') {
            out.push('…');
        }
        pieces.retain(|piece| piece.3 <= at);
        pieces.push((text.len(), text.len(), at, out.len()));
        unclosed_or_cutoff = true;
    }
    RedactedRun { out, pieces, closed_backtick, unclosed_or_cutoff }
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
    if bound.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
    if bound.eq_ignore_ascii_case("default") || bound.eq_ignore_ascii_case("maxvalue") {
        return bound.to_string();
    }
    redact_inner(bound, grammar, true, double_quote_for(grammar, false), true)
}

fn is_exact_iso_date_or_timestamp(s: &str) -> bool {
    if s.len() < 10 || s.len() > 35 || s.trim() != s {
        return false;
    }
    if s.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\t' | b'\\' | b'\'')) {
        return false;
    }
    let b = s.as_bytes();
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
    if s.len() == 10 {
        crate::format::epoch_seconds(&format!("{s}T00:00:00Z")).is_some()
    } else {
        crate::format::epoch_seconds(s).is_some()
    }
}
