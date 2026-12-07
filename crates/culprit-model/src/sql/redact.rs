//! SQL literal, prose, and four-part identifier redaction across all engine dialects.
//!
//! Lexical scanning is shared with [`crate::sql::scanner`] so quoting, dollar-quoted strings, dialect escapes, and
//! MySQL `ANSI_QUOTES` mode agree with statement safety and fingerprinting.

use super::scanner::{
    ProseSpan, RawSpan, ScanOptions, Scanner, has_apparent_inner_block_opener, scan_prose, scan_spanned,
    skip_quoted_closed_bytes,
};
use crate::dialect::{Backslash, DoubleQuote, GrammarProfile, LineCommentKind, SqlMode};

/// Maximum byte length accepted by statement, prose, and partition-bound redaction before failing closed.
pub const MAX_REDACT_INPUT_BYTES: usize = crate::plan::MAX_PLAN_BYTES;

/// Maximum parenthesis nesting depth tracked during SQL redaction before failing closed.
pub const MAX_REDACT_PAREN_DEPTH: usize = 256;

/// Maximum token count scanned during SQL, expression, or prose redaction before failing closed.
pub const MAX_REDACT_TOKENS: usize = 65_536;

/// Resource bound reached during redaction; callers that require a redacted string fail closed to `"…"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactLimit {
    InputTooLarge,
    NestingTooDeep,
    TooManyTokens,
}

/// Origin of prose handed to prose redaction; there is no default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProseSource {
    /// Text authored by the product itself (P1–P5).
    Product,
    /// Text supplied by an end user, such as a share title or timeline mark (P1–P4; all numbers masked).
    User,
    /// Text produced by a database engine or driver; withheld whole.
    Engine,
}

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

/// Redact SQL under the grammar, returning a typed fail-closed reason when an input size or nesting cap is exceeded.
pub fn redact_sql_checked(text: &str, grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    redact_inner_checked(text, grammar, true, double_quote_for(grammar, false), false)
}

pub fn redact_sql_in_mode_for_grammar(text: &str, grammar: &GrammarProfile, ansi_quotes: bool) -> String {
    redact(text, grammar, true, double_quote_for(grammar, ansi_quotes))
}

/// Redact a SQL expression (plan predicate, index/partition expression, filter, default, check constraint)
/// under the grammar, failing closed to `"…"` when a resource limit is exceeded (S9).
pub fn redact_expression_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    redact_expression_checked(text, grammar).unwrap_or_else(|_| crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact a SQL expression under the grammar, returning a typed limit error when a resource cap is exceeded (S9).
pub fn redact_expression_checked(text: &str, _grammar: &GrammarProfile) -> Result<String, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    Ok(crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact prose under the grammar according to its declared source; there is no default source.
/// `ProseSource::Engine` always returns the withheld placeholder whole.
pub fn redact_prose_for_grammar(text: &str, grammar: &GrammarProfile, source: ProseSource) -> String {
    redact_prose_checked(text, grammar, source).unwrap_or_else(|_| crate::REDACTED_PLACEHOLDER.to_owned())
}

/// Redact prose under the grammar according to its declared source, returning a typed limit error on overflow.
pub fn redact_prose_checked(text: &str, grammar: &GrammarProfile, source: ProseSource) -> Result<String, RedactLimit> {
    if matches!(source, ProseSource::Engine) {
        return Ok(crate::REDACTED_PLACEHOLDER.to_owned());
    }
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    Ok(redact_prose_spans(text, grammar, false, false))
}

pub fn redact_prose_in_mode_for_grammar(
    text: &str,
    grammar: &GrammarProfile,
    ansi_quotes: bool,
    source: ProseSource,
) -> String {
    if matches!(source, ProseSource::Engine) {
        return crate::REDACTED_PLACEHOLDER.to_owned();
    }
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
    match redact_stream(tail, grammar, true, double_quote, fence_len, false) {
        Ok(StreamedRun { out, closed_backtick: Some(at), unclosed_or_cutoff: false, .. }) => {
            CodeSpanResult::Closed { text: out, consumed_until_backtick: at }
        }
        Ok(StreamedRun { out, .. }) => CodeSpanResult::FailClosedToEof(out),
        Err(_) => CodeSpanResult::FailClosedToEof("…".into()),
    }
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

fn flush_sized_buffer(buf: SizedTypeBuffer, keep_numbers: bool, out: &mut String) -> Option<(usize, usize)> {
    let first_start = buf.spans.first()?.start;
    let last_end = buf.spans.last()?.end;
    for item in buf.spans {
        if item.is_size_number && !keep_numbers {
            out.push('?');
        } else {
            out.push_str(&item.text);
        }
    }
    Some((first_start, last_end))
}

struct StreamedRun {
    out: String,
    closed_backtick: Option<usize>,
    unclosed_or_cutoff: bool,
    #[cfg(test)]
    max_scratch_cap: usize,
    #[cfg(test)]
    max_parens_depth: usize,
    #[cfg(test)]
    scanner_steps: usize,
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
    redact_inner_checked(text, grammar, numbers, double_quote, preserve_iso_dates).unwrap_or_else(|_| "…".into())
}

fn redact_inner_checked(
    text: &str,
    grammar: &GrammarProfile,
    numbers: bool,
    double_quote: DoubleQuote,
    preserve_iso_dates: bool,
) -> Result<String, RedactLimit> {
    Ok(redact_stream(text, grammar, numbers, double_quote, 0, preserve_iso_dates)?.out)
}

fn redact_stream(
    text: &str,
    grammar: &GrammarProfile,
    numbers: bool,
    double_quote: DoubleQuote,
    stop_at_backtick_run: usize,
    preserve_iso_dates: bool,
) -> Result<StreamedRun, RedactLimit> {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return Err(RedactLimit::InputTooLarge);
    }
    let modes = redact_backslash_modes(grammar);
    let primary_mode = SqlMode { backslash: modes[0].unwrap(), double_quote };
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut buf0 = String::new();
    let mut closed_backtick = None;
    let mut unclosed_or_cutoff = false;
    let mut saw_unclosed_quote = false;
    let mut first_backslash_quote_out: Option<usize> = None;

    let run_dual = modes[1].is_some() && text.as_bytes().contains(&b'\\');
    let mut r0 = ModeRedactor::new(text, grammar, numbers, primary_mode, stop_at_backtick_run, preserve_iso_dates);

    if !run_dual {
        loop {
            match r0.next_piece(&mut buf0) {
                StepOutcome::Limit(limit) => return Err(limit),
                StepOutcome::Done => break,
                StepOutcome::ClosedBacktick(at) => {
                    closed_backtick = Some(at);
                    break;
                }
                StepOutcome::Piece {
                    unclosed_or_cutoff: piece_cutoff,
                    saw_unclosed_quote: piece_unclosed,
                    is_ambiguous_backslash_quote,
                    ..
                } => {
                    if is_ambiguous_backslash_quote {
                        first_backslash_quote_out.get_or_insert(out.len());
                    }
                    out.push_str(&buf0);
                    unclosed_or_cutoff |= piece_cutoff;
                    saw_unclosed_quote |= piece_unclosed;
                }
            }
        }
        if saw_unclosed_quote && let Some(at) = first_backslash_quote_out {
            out.truncate(at);
            if !out.ends_with('…') {
                out.push('…');
            }
            unclosed_or_cutoff = true;
            closed_backtick = None;
        }
        return Ok(StreamedRun {
            out,
            closed_backtick,
            unclosed_or_cutoff,
            #[cfg(test)]
            max_scratch_cap: buf0.capacity(),
            #[cfg(test)]
            max_parens_depth: r0.max_parens_depth,
            #[cfg(test)]
            scanner_steps: r0.scanner.steps(),
        });
    }

    let alt_mode = SqlMode { backslash: modes[1].unwrap(), double_quote };
    let mut r1 = ModeRedactor::new(text, grammar, numbers, alt_mode, stop_at_backtick_run, preserve_iso_dates);
    let mut buf1 = String::new();
    loop {
        let s0 = r0.next_piece(&mut buf0);
        let s1 = r1.next_piece(&mut buf1);
        match (s0, s1) {
            (StepOutcome::Limit(limit), _) | (_, StepOutcome::Limit(limit)) => return Err(limit),
            (StepOutcome::Done, StepOutcome::Done) => break,
            (StepOutcome::ClosedBacktick(a), StepOutcome::ClosedBacktick(b)) if a == b => {
                closed_backtick = Some(a);
                break;
            }
            (
                StepOutcome::Piece { start: a0, end: b0, unclosed_or_cutoff: u0, .. },
                StepOutcome::Piece { start: a1, end: b1, unclosed_or_cutoff: u1, .. },
            ) if a0 == a1 && b0 == b1 && buf0 == buf1 => {
                out.push_str(&buf0);
                unclosed_or_cutoff |= u0 || u1;
            }
            _ => {
                if !out.ends_with('…') {
                    out.push('…');
                }
                unclosed_or_cutoff = true;
                closed_backtick = None;
                break;
            }
        }
    }
    Ok(StreamedRun {
        out,
        closed_backtick,
        unclosed_or_cutoff,
        #[cfg(test)]
        max_scratch_cap: buf0.capacity().max(buf1.capacity()),
        #[cfg(test)]
        max_parens_depth: r0.max_parens_depth.max(r1.max_parens_depth),
        #[cfg(test)]
        scanner_steps: r0.scanner.steps().saturating_add(r1.scanner.steps()),
    })
}

enum StepOutcome {
    Piece {
        start: usize,
        end: usize,
        unclosed_or_cutoff: bool,
        saw_unclosed_quote: bool,
        is_ambiguous_backslash_quote: bool,
    },
    ClosedBacktick(usize),
    Done,
    Limit(RedactLimit),
}

struct ModeRedactor<'a, 'grammar> {
    scanner: Scanner<'a, 'grammar>,
    text: &'a str,
    grammar: &'grammar GrammarProfile,
    numbers: bool,
    mode: SqlMode,
    stop_at_backtick_run: usize,
    preserve_iso_dates: bool,
    parens: Vec<ParenKind>,
    #[cfg(test)]
    max_parens_depth: usize,
    last_word: String,
    last_word_is_sized_type: bool,
    last_word_can_open_option_clause: bool,
    prev_allows_option_clause: bool,
    after_explicit_type_intro: bool,
    prev_token_allows_ddl_type: bool,
    prev_was_dot: bool,
    saw_any_token: bool,
    stmt_lead: StatementLead,
    in_settings_clause: bool,
    expect_setting_value: bool,
    insert_has_payload: bool,
    pending_span: Option<(usize, usize, RawSpan<'a>)>,
    finished: bool,
}

impl<'a, 'grammar> ModeRedactor<'a, 'grammar> {
    fn new(
        text: &'a str,
        grammar: &'grammar GrammarProfile,
        numbers: bool,
        mode: SqlMode,
        stop_at_backtick_run: usize,
        preserve_iso_dates: bool,
    ) -> Self {
        let options = if stop_at_backtick_run > 0 {
            ScanOptions::for_redact_mode(grammar, mode).stop_at_backtick_run(stop_at_backtick_run)
        } else {
            ScanOptions::for_redact_mode(grammar, mode)
        };
        Self {
            scanner: Scanner::new(text, options),
            text,
            grammar,
            numbers,
            mode,
            stop_at_backtick_run,
            preserve_iso_dates,
            parens: Vec::new(),
            #[cfg(test)]
            max_parens_depth: 0,
            last_word: String::new(),
            last_word_is_sized_type: false,
            last_word_can_open_option_clause: false,
            prev_allows_option_clause: false,
            after_explicit_type_intro: false,
            prev_token_allows_ddl_type: false,
            prev_was_dot: false,
            saw_any_token: false,
            stmt_lead: StatementLead::None,
            in_settings_clause: false,
            expect_setting_value: false,
            insert_has_payload: false,
            pending_span: None,
            finished: false,
        }
    }

    fn pull_span(&mut self) -> Option<(usize, usize, RawSpan<'a>)> {
        self.pending_span.take().or_else(|| self.scanner.next_span())
    }

    fn is_closing_backtick(&self, span: RawSpan<'_>) -> bool {
        self.stop_at_backtick_run > 0
            && matches!(span, RawSpan::Punct(p) if p.len() == self.stop_at_backtick_run && p.bytes().all(|b| b == b'`'))
    }

    fn next_piece(&mut self, out: &mut String) -> StepOutcome {
        out.clear();
        if self.finished {
            return StepOutcome::Done;
        }

        // Handle buffered sized-type parentheses cohesively (at most 7 tokens due to whitespace coalescing).
        while matches!(self.parens.last(), Some(ParenKind::SizedType(_))) {
            let Some((start, end, span)) = self.pull_span() else {
                if let Some(ParenKind::SizedType(buf)) = self.parens.pop()
                    && let Some((b_start, b_end)) = flush_sized_buffer(buf, false, out)
                {
                    return StepOutcome::Piece {
                        start: b_start,
                        end: b_end,
                        unclosed_or_cutoff: false,
                        saw_unclosed_quote: false,
                        is_ambiguous_backslash_quote: false,
                    };
                }
                return StepOutcome::Done;
            };
            if self.is_closing_backtick(span) {
                if let Some(ParenKind::SizedType(buf)) = self.parens.pop()
                    && let Some((b_start, b_end)) = flush_sized_buffer(buf, false, out)
                {
                    self.pending_span = Some((start, end, span));
                    return StepOutcome::Piece {
                        start: b_start,
                        end: b_end,
                        unclosed_or_cutoff: false,
                        saw_unclosed_quote: false,
                        is_ambiguous_backslash_quote: false,
                    };
                }
                self.finished = true;
                return StepOutcome::ClosedBacktick(start);
            }
            match span {
                RawSpan::Whitespace(ws) => {
                    if let Some(ParenKind::SizedType(buf)) = self.parens.last_mut() {
                        buf.spans.push(BufferedSpan { start, end, text: ws.to_owned(), is_size_number: false });
                    }
                    continue;
                }
                RawSpan::Number(raw) if is_bare_type_size(raw) => {
                    let accepted = if let Some(ParenKind::SizedType(buf)) = self.parens.last_mut()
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
                        continue;
                    }
                }
                RawSpan::Punct(",") => {
                    let accepted = if let Some(ParenKind::SizedType(buf)) = self.parens.last_mut()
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
                        continue;
                    }
                }
                RawSpan::Word(word) if word.eq_ignore_ascii_case("max") => {
                    let accepted = if let Some(ParenKind::SizedType(buf)) = self.parens.last_mut()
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
                        continue;
                    }
                }
                RawSpan::Punct(")") => {
                    let mut piece_start = start;
                    if let Some(ParenKind::SizedType(buf)) = self.parens.pop() {
                        let keep = !buf.expecting_num;
                        if let Some((b_start, _)) = flush_sized_buffer(buf, keep, out) {
                            piece_start = b_start;
                        }
                    }
                    out.push(')');
                    self.last_word.clear();
                    self.last_word_is_sized_type = false;
                    self.last_word_can_open_option_clause = false;
                    self.prev_allows_option_clause = true;
                    self.after_explicit_type_intro = false;
                    self.prev_token_allows_ddl_type = false;
                    self.prev_was_dot = false;
                    return StepOutcome::Piece {
                        start: piece_start,
                        end,
                        unclosed_or_cutoff: false,
                        saw_unclosed_quote: false,
                        is_ambiguous_backslash_quote: false,
                    };
                }
                _ => {}
            }
            // Anything else inside a candidate sized-type paren invalidates it: flush buffered digits as `?`.
            if let Some(ParenKind::SizedType(buf)) = self.parens.pop() {
                self.parens.push(ParenKind::Normal);
                if let Some((b_start, b_end)) = flush_sized_buffer(buf, false, out) {
                    self.pending_span = Some((start, end, span));
                    return StepOutcome::Piece {
                        start: b_start,
                        end: b_end,
                        unclosed_or_cutoff: false,
                        saw_unclosed_quote: false,
                        is_ambiguous_backslash_quote: false,
                    };
                }
                // Buffer was empty: process `(start, end, span)` right away.
                self.pending_span = Some((start, end, span));
                break;
            }
        }

        let Some((start, end, span)) = self.pull_span() else {
            self.finished = true;
            return StepOutcome::Done;
        };
        if self.is_closing_backtick(span) {
            self.finished = true;
            return StepOutcome::ClosedBacktick(start);
        }

        let mut unclosed_or_cutoff = false;
        let mut saw_unclosed_quote = false;
        let mut is_ambiguous_backslash_quote = false;

        match span {
            RawSpan::Whitespace(ws) => {
                if matches!(self.stmt_lead, StatementLead::Copy { saw_stdin: true, .. })
                    && self.parens.is_empty()
                    && let Some(nl) = ws.find(['\n', '\r'])
                {
                    let nl_end = if ws.as_bytes().get(nl) == Some(&b'\r') && ws.as_bytes().get(nl + 1) == Some(&b'\n') {
                        nl + 2
                    } else {
                        nl + 1
                    };
                    out.push_str(&ws[..nl_end]);
                    if !self.text[start + nl_end..].trim().is_empty() {
                        out.push('…');
                    }
                    unclosed_or_cutoff = true;
                    self.finished = true;
                } else {
                    out.push_str(ws);
                }
            }
            RawSpan::LineComment { raw, kind } => mask_line_comment(out, kind, raw),
            RawSpan::OpaqueText(raw) => {
                debug_assert!(!raw.is_empty());
                out.push('…');
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::BlockComment { raw, body, closed } => {
                mask_block_comment(out, raw, body, closed, self.grammar, self.mode);
                if !closed {
                    unclosed_or_cutoff = true;
                    self.finished = true;
                }
            }
            RawSpan::StringLiteral { quote: '"', body, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                } else if body.ends_with('\\') || body.contains("\\\"") {
                    is_ambiguous_backslash_quote = true;
                }
                out.push_str("\"?\"");
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::StringLiteral { raw, body, closed, .. } => {
                let is_e_literal = self.grammar.e_prefixed_string_escapes && self.last_word.eq_ignore_ascii_case("e");
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                } else if !is_e_literal && (body.ends_with('\\') || body.contains("\\'")) {
                    is_ambiguous_backslash_quote = true;
                }
                if self.preserve_iso_dates && closed && is_exact_iso_date_or_timestamp(body) {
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
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::QuotedIdentifier { raw, closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                    out.push('…');
                    self.finished = true;
                } else {
                    out.push_str(raw);
                }
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = self.stmt_lead == StatementLead::Ddl;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::DollarString { closed, .. } => {
                if !closed {
                    saw_unclosed_quote = true;
                    unclosed_or_cutoff = true;
                }
                out.push_str("'?'");
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Placeholder(raw) | RawSpan::Marker(raw) => {
                out.push_str(raw);
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = raw.starts_with('@');
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Guid(_) => {
                out.push('?');
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Number(raw) => {
                let in_option = matches!(self.parens.last(), Some(ParenKind::OptionClause));
                let hint = in_option
                    && HINTS_WITH_A_NUMBER.iter().any(|h| h.eq_ignore_ascii_case(&self.last_word))
                    && raw.bytes().all(|b| b.is_ascii_digit())
                    && raw.parse::<u32>().is_ok_and(|n| n <= MAX_HINT_NUMBER);
                if self.numbers && !hint {
                    out.push('?');
                } else {
                    out.push_str(raw);
                }
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Word(word) => {
                if self.stmt_lead == StatementLead::None && self.parens.is_empty() {
                    self.stmt_lead = if word.eq_ignore_ascii_case("copy") {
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
                } else if self.stmt_lead == StatementLead::Ddl
                    && !matches!(self.parens.last(), Some(ParenKind::Cast))
                    && ["view", "as", "select", "with", "values", "from", "where", "begin", "return"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw))
                {
                    self.stmt_lead = StatementLead::Other;
                    self.prev_token_allows_ddl_type = false;
                } else if let StatementLead::Copy { saw_from, saw_stdin } = &mut self.stmt_lead
                    && self.parens.is_empty()
                {
                    if word.eq_ignore_ascii_case("from") {
                        *saw_from = true;
                    } else if *saw_from && word.eq_ignore_ascii_case("stdin") {
                        *saw_stdin = true;
                    }
                }

                if self.parens.is_empty()
                    && word.eq_ignore_ascii_case("settings")
                    && !self.prev_was_dot
                    && !["from", "join", "into", "update", "table", "view", "on"]
                        .iter()
                        .any(|kw| self.last_word.eq_ignore_ascii_case(kw))
                {
                    self.in_settings_clause = true;
                    self.expect_setting_value = false;
                } else if self.in_settings_clause
                    && self.parens.is_empty()
                    && !self.expect_setting_value
                    && ["format", "union", "intersect", "except", "select", "into"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw))
                {
                    self.in_settings_clause = false;
                }

                let in_pragma_args = self.parens.iter().any(|p| matches!(p, ParenKind::PragmaArgs));
                let is_setting_rhs = (self.expect_setting_value || in_pragma_args) && !is_safe_setting_keyword(word);
                let mask_word =
                    self.numbers && (is_boolean_or_null_word(word) || is_unquoted_hex_hash(word) || is_setting_rhs);
                if mask_word {
                    out.push('?');
                } else {
                    out.push_str(word);
                }

                let in_convert_first = matches!(self.parens.last(), Some(ParenKind::ConvertFirstArg));
                let is_sized_name = SIZED_TYPES.iter().any(|t| t.eq_ignore_ascii_case(word));
                let is_func_colliding = FUNCTION_COLLIDING_SIZED_TYPES.iter().any(|t| t.eq_ignore_ascii_case(word));
                let explicit_type_pos = self.after_explicit_type_intro || in_convert_first;
                let standalone_type_pos = !self.saw_any_token && !is_func_colliding;
                let ddl_type_pos = self.prev_token_allows_ddl_type;
                self.last_word_is_sized_type =
                    is_sized_name && (explicit_type_pos || standalone_type_pos || ddl_type_pos);

                if matches!(self.stmt_lead, StatementLead::Set)
                    && self.parens.is_empty()
                    && word.eq_ignore_ascii_case("to")
                {
                    self.expect_setting_value = true;
                }

                let in_cast = matches!(self.parens.last(), Some(ParenKind::Cast));
                self.after_explicit_type_intro = ["type", "returns"].iter().any(|kw| word.eq_ignore_ascii_case(kw))
                    || (in_cast && word.eq_ignore_ascii_case("as"))
                    || (self.after_explicit_type_intro && word.eq_ignore_ascii_case("character"));
                self.prev_token_allows_ddl_type = self.stmt_lead == StatementLead::Ddl
                    && !["create", "alter", "table", "column", "add", "as", "default", "constraint", "primary", "key"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw));
                self.last_word_can_open_option_clause =
                    self.parens.is_empty() && self.prev_allows_option_clause && word.eq_ignore_ascii_case("option");
                self.prev_allows_option_clause = ![
                    "select", "distinct", "all", "where", "and", "or", "not", "case", "when", "then", "else", "on",
                    "set", "values", "from", "join", "into", "update", "delete", "return", "as", "by", "having", "in",
                    "like", "is", "between", "option",
                ]
                .iter()
                .any(|kw| word.eq_ignore_ascii_case(kw));
                self.prev_was_dot = false;
                self.saw_any_token = true;

                self.last_word.clear();
                self.last_word.push_str(word);
                if self.grammar.insert_format_has_raw_payload && self.parens.is_empty() {
                    self.insert_has_payload |= self.last_word.eq_ignore_ascii_case("insert");
                    if self.insert_has_payload && self.last_word.eq_ignore_ascii_case("format") {
                        // Raw input following INSERT FORMAT is not SQL and can contain unquoted application data.
                        out.push_str(" …");
                        unclosed_or_cutoff = true;
                        self.finished = true;
                    }
                }
            }
            RawSpan::Semicolon => {
                out.push(';');
                if matches!(self.stmt_lead, StatementLead::Copy { saw_stdin: true, .. })
                    && !self.text[end..].trim().is_empty()
                {
                    out.push_str(" …");
                    unclosed_or_cutoff = true;
                    self.finished = true;
                }
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = false;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.stmt_lead = StatementLead::None;
                self.in_settings_clause = false;
                self.expect_setting_value = false;
                self.insert_has_payload = false;
                self.saw_any_token = true;
            }
            RawSpan::Punct("(") => {
                if self.parens.len() >= MAX_REDACT_PAREN_DEPTH {
                    self.finished = true;
                    return StepOutcome::Limit(RedactLimit::NestingTooDeep);
                }
                let kind = if self.numbers && self.last_word_is_sized_type {
                    ParenKind::SizedType(SizedTypeBuffer::new())
                } else if self.last_word_can_open_option_clause {
                    ParenKind::OptionClause
                } else if ["cast", "try_cast"].iter().any(|f| self.last_word.eq_ignore_ascii_case(f)) {
                    ParenKind::Cast
                } else if ["convert", "convert_implicit", "try_convert"]
                    .iter()
                    .any(|f| self.last_word.eq_ignore_ascii_case(f))
                {
                    ParenKind::ConvertFirstArg
                } else if self.stmt_lead == StatementLead::Pragma && self.parens.is_empty() {
                    ParenKind::PragmaArgs
                } else {
                    ParenKind::Normal
                };
                self.parens.push(kind);
                #[cfg(test)]
                {
                    self.max_parens_depth = self.max_parens_depth.max(self.parens.len());
                }
                out.push('(');
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = false;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Punct(")") => {
                self.parens.pop();
                out.push(')');
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = true;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Punct(",") => {
                out.push(',');
                if matches!(self.parens.last(), Some(ParenKind::ConvertFirstArg)) {
                    *self.parens.last_mut().unwrap() = ParenKind::Normal;
                }
                if self.parens.is_empty() {
                    self.expect_setting_value = false;
                }
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = false;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Punct("::") => {
                out.push_str("::");
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = false;
                self.after_explicit_type_intro = true;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Punct("=") => {
                out.push('=');
                if (matches!(self.stmt_lead, StatementLead::Set | StatementLead::Pragma) || self.in_settings_clause)
                    && self.parens.is_empty()
                {
                    self.expect_setting_value = true;
                }
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = false;
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.prev_was_dot = false;
                self.saw_any_token = true;
            }
            RawSpan::Punct(other) => {
                out.push_str(other);
                self.prev_was_dot = other == ".";
                self.last_word.clear();
                self.last_word_is_sized_type = false;
                self.last_word_can_open_option_clause = false;
                self.prev_allows_option_clause = other == "*";
                self.after_explicit_type_intro = false;
                self.prev_token_allows_ddl_type = false;
                self.saw_any_token = true;
            }
        }
        StepOutcome::Piece { start, end, unclosed_or_cutoff, saw_unclosed_quote, is_ambiguous_backslash_quote }
    }
}

/// SQL Server names columns in plans as `[database].[schema].[table].[column]`. Drop the database part, so an export
/// doesn't name the database and plans from two environments read the same.
pub fn strip_database(text: &str) -> String {
    strip_parts(text, 3)
}

pub fn strip_parts(text: &str, keep: usize) -> String {
    if text.len() > MAX_REDACT_INPUT_BYTES {
        return "…".into();
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::{
        DashCommentRule, DollarQuote, HashLineComment, IdentifierQuote, LineCommentEnd, PredicateCase, PreviewLimit,
        SettingTextLiteral,
    };

    fn dual_mode_grammar() -> GrammarProfile {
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
            counter_update_last_insert_id: false,
            implicit_statement_boundary: None,
            #[cfg(feature = "native-profile")]
            maintenance: None,
            redact_template_leads: &[],
            redact_ddl_modifiers: &[],
            redact_parameter_header: false,
            redact_explain_forms: &[],
            redact_explain_paren_options: &[],
            redact_known_non_template_leads: &[],
            redact_batch_terminator: None,
            redact_implicit_boundary_words: &[],
            redact_implicit_boundary_exceptions: &[],
            redact_cut_clauses: &[],
            redact_external_relation_functions: &[],
            redact_parameter_markers: &[],
            two_part_relation_leads_with_database: false,
            redact_two_part_builtin_qualifiers: &[],
        }
    }

    #[test]
    fn checked_redaction_returns_typed_limits_and_streams_with_bounded_scratch_and_depth() {
        let grammar = dual_mode_grammar();

        let oversize = "a".repeat(MAX_REDACT_INPUT_BYTES + 1);
        assert_eq!(redact_sql_checked(&oversize, &grammar), Err(RedactLimit::InputTooLarge));

        let at_cap = format!("SELECT {}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH), ")".repeat(MAX_REDACT_PAREN_DEPTH));
        assert!(redact_sql_checked(&at_cap, &grammar).is_ok());

        let over_cap =
            format!("SELECT {}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1), ")".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(redact_sql_checked(&over_cap, &grammar), Err(RedactLimit::NestingTooDeep));
        assert_eq!(redact_sql_for_grammar(&over_cap, &grammar), "…");

        // 64 KiB of punctuation with a trailing contested backslash literal runs dual-mode streaming
        // in O(1) per-token scratch space (no piece vectors) and linear scanner steps.
        let mut wide = String::from("SELECT ");
        for _ in 0..32_000 {
            wide.push_str(", ");
        }
        wide.push_str("'a\\' CANARY'");
        let run = redact_stream(&wide, &grammar, true, DoubleQuote::Identifier, 0, false).unwrap();
        assert!(!run.out.contains("CANARY"));
        assert!(run.out.ends_with('…'));
        assert!(run.max_scratch_cap <= 64, "scratch buffer grew to {} bytes", run.max_scratch_cap);
        assert!(run.max_parens_depth <= MAX_REDACT_PAREN_DEPTH);
        assert!(
            run.scanner_steps <= 4 * wide.len(),
            "dual-mode streaming steps {} exceeded linear budget for {} bytes",
            run.scanner_steps,
            wide.len()
        );
    }
}
