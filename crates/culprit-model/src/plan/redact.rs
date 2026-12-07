//! Allow-list, fail-closed redaction of portable JSON and text plan formats.

use crate::{
    GrammarProfile, PlanPolicy, PlanProfile,
    dialect::{HashLineComment, SqlMode},
    sql::{
        redact_sql_for_grammar,
        scanner::{RawSpan, ScanOptions, scan_spanned},
        strip_database,
    },
};

/// Primitive grammar and role codes shared between engine-declared [`PlanProfile`] vocabularies
/// and the portable plan redactors without adding new types to the profile boundary surface.
pub mod plan_redaction_codes {
    // EXPLAIN text measure value grammars.
    pub const MEASURE_COUNT: u8 = 1;
    pub const MEASURE_SIGNED_INT: u8 = 2;
    pub const MEASURE_NUMBER: u8 = 3;
    pub const MEASURE_TIME_MS: u8 = 4;
    pub const MEASURE_SIZE: u8 = 5;
    pub const MEASURE_BUFFERS: u8 = 6;
    pub const MEASURE_SORT_METHOD: u8 = 7;
    pub const MEASURE_HEAP_BLOCKS: u8 = 8;
    pub const MEASURE_BATCHES: u8 = 9;
    pub const MEASURE_IO_TIMINGS: u8 = 10;
    pub const MEASURE_JIT_OPTIONS: u8 = 11;
    pub const MEASURE_JIT_TIMING: u8 = 12;
    pub const MEASURE_CACHE_STATS: u8 = 13;
    pub const MEASURE_WAL: u8 = 14;
    pub const MEASURE_STORAGE_TIME: u8 = 15;
    pub const MEASURE_EMPTY: u8 = 16;

    // EXPLAIN JSON key roles.
    pub const JSON_CONTAINER: u8 = 1;
    pub const JSON_METRIC: u8 = 2;
    pub const JSON_IDENT: u8 = 3;
    pub const JSON_PRODUCT_ID: u8 = 4;
    pub const JSON_EXPR: u8 = 5;
    pub const JSON_ENUM_OP: u8 = 6;
    pub const JSON_BOOL: u8 = 7;

    // Plan / PlanNode display property key roles.
    pub const PROP_METRIC: u8 = 1;
    pub const PROP_IDENT: u8 = 2;
    pub const PROP_TIMESTAMP: u8 = 3;
    pub const PROP_EXPR: u8 = 4;
    pub const PROP_BOOL: u8 = 5;
    pub const PROP_PRUNING_RATIO: u8 = 6;
    pub const PROP_SIGNED_INT: u8 = 7;
    pub const PROP_HEX_HASH: u8 = 8;
    pub const PROP_VERSION: u8 = 9;
    pub const PROP_JSON: u8 = 10;
}

use plan_redaction_codes as codes;

/// Maximum JSON container nesting accepted before parsing an untrusted native JSON plan.
const MAX_JSON_PLAN_DEPTH: usize = 256;

/// Maximum byte length of a single identifier token accepted by [`sanitize_scanner_identifier`].
const MAX_IDENTIFIER_BYTES: usize = 1024;

/// Units a plan writes after a measured number: sizes ("106M", "1G", "8kB", "4MB"),
/// times ("0.5ms") and shares ("10%").
const MEASUREMENT_UNITS: &[&str] = &[
    "K", "M", "G", "T", "P", "E", "B", "KB", "kB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "TiB", "ms", "us", "s", "%",
];

const SIZE_UNITS: &[&str] = &["B", "kB", "KB", "MB", "GB", "TB", "K", "M", "G", "T", "KiB", "MiB", "GiB", "TiB"];

const SORT_METHODS: &[&str] = &["quicksort", "top-N heapsort", "external sort", "external merge", "still in progress"];

/// Closed portable fallback vocabulary used only by legacy grammar-only callers without a [`PlanProfile`].
struct PlanVocab<'a> {
    operators: &'a [&'a str],
    text_labels: &'a [&'a str],
    text_measures: &'a [(&'a str, u8)],
    trailing_metric_keys: &'a [&'a str],
    json_keys: &'a [(&'a str, u8)],
    json_enums: &'a [(&'a str, &'a [&'a str])],
    redact_database_qualifiers: bool,
}

impl<'a> PlanVocab<'a> {
    fn from_profile(profile: &'a PlanProfile) -> Self {
        Self {
            operators: profile.plan_operators,
            text_labels: profile.plan_text_labels,
            text_measures: profile.plan_text_measures,
            trailing_metric_keys: profile.plan_trailing_metric_keys,
            json_keys: profile.plan_json_keys,
            json_enums: profile.plan_json_enums,
            redact_database_qualifiers: profile.redact_database_qualifiers,
        }
    }

    const fn portable_default() -> Self {
        Self {
            operators: DEFAULT_OPERATORS,
            text_labels: DEFAULT_TEXT_LABELS,
            text_measures: DEFAULT_TEXT_MEASURES,
            trailing_metric_keys: DEFAULT_TRAILING_METRIC_KEYS,
            json_keys: DEFAULT_JSON_KEYS,
            json_enums: &[],
            redact_database_qualifiers: false,
        }
    }
}

const DEFAULT_TRAILING_METRIC_KEYS: &[&str] = &["cost", "rows", "width", "time", "loops"];

const DEFAULT_OPERATORS: &[&str] = &[
    "Aggregate",
    "Filter",
    "Gather",
    "Gather Merge",
    "Hash",
    "Hash Join",
    "Index Only Scan",
    "Index Scan",
    "Limit",
    "Merge Join",
    "Nested Loop",
    "Result",
    "Seq Scan",
    "Sort",
    "Table Scan",
];

const DEFAULT_TEXT_LABELS: &[&str] = &[
    "Filter",
    "Group Key",
    "Hash Cond",
    "Index Cond",
    "Join Filter",
    "Merge Cond",
    "Output",
    "Recheck Cond",
    "Sort Key",
];

const DEFAULT_TEXT_MEASURES: &[(&str, u8)] = &[
    ("Batches", codes::MEASURE_BATCHES),
    ("Buckets", codes::MEASURE_BATCHES),
    ("Buffers", codes::MEASURE_BUFFERS),
    ("Cache Evictions", codes::MEASURE_COUNT),
    ("Cache Hits", codes::MEASURE_COUNT),
    ("Cache Misses", codes::MEASURE_COUNT),
    ("Disk Usage", codes::MEASURE_SIZE),
    ("Evictions", codes::MEASURE_COUNT),
    ("Execution Time", codes::MEASURE_TIME_MS),
    ("Functions", codes::MEASURE_COUNT),
    ("Heap Blocks", codes::MEASURE_HEAP_BLOCKS),
    ("Heap Fetches", codes::MEASURE_COUNT),
    ("Hits", codes::MEASURE_CACHE_STATS),
    ("I/O Timings", codes::MEASURE_IO_TIMINGS),
    ("JIT", codes::MEASURE_EMPTY),
    ("Memory Usage", codes::MEASURE_SIZE),
    ("Misses", codes::MEASURE_COUNT),
    ("Options", codes::MEASURE_JIT_OPTIONS),
    ("Overflows", codes::MEASURE_COUNT),
    ("Peak Memory Usage", codes::MEASURE_SIZE),
    ("Planning", codes::MEASURE_EMPTY),
    ("Planning Time", codes::MEASURE_TIME_MS),
    ("Query Identifier", codes::MEASURE_SIGNED_INT),
    ("Rows Removed by Filter", codes::MEASURE_COUNT),
    ("Rows Removed by Index Recheck", codes::MEASURE_COUNT),
    ("Rows Removed by Join Filter", codes::MEASURE_COUNT),
    ("Sort Method", codes::MEASURE_SORT_METHOD),
    ("Timing", codes::MEASURE_JIT_TIMING),
    ("Triggers", codes::MEASURE_EMPTY),
    ("WAL", codes::MEASURE_WAL),
    ("Workers Launched", codes::MEASURE_COUNT),
    ("Workers Planned", codes::MEASURE_COUNT),
];

const DEFAULT_JSON_KEYS: &[(&str, u8)] = &[
    ("Cost", codes::JSON_METRIC),
    ("Filter", codes::JSON_EXPR),
    ("Hash Cond", codes::JSON_EXPR),
    ("Index Cond", codes::JSON_EXPR),
    ("Join Filter", codes::JSON_EXPR),
    ("Merge Cond", codes::JSON_EXPR),
    ("Node Type", codes::JSON_ENUM_OP),
    ("Output", codes::JSON_EXPR),
    ("Plan", codes::JSON_CONTAINER),
    ("Plan Rows", codes::JSON_METRIC),
    ("Plans", codes::JSON_CONTAINER),
    ("Rows", codes::JSON_METRIC),
    ("Time", codes::JSON_METRIC),
];

/// A value whose syntax is a measurement (finite number, number with a measurement unit, or boolean).
/// Callers must check the field's declared role before calling this; an arbitrary field holding a
/// number is not automatically a measurement.
pub fn is_measurement(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    let unit_at = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(unit_at);
    let plain_number = is_plain_decimal(v);
    let with_unit = is_plain_decimal(number) && {
        let rest = unit.trim_start_matches(' ');
        !rest.is_empty() && unit.len() - rest.len() <= 1 && MEASUREMENT_UNITS.contains(&rest)
    };
    plain_number || with_unit || matches!(v.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no")
}

/// Mask literal text in a valid JSON plan using the engine's declared plan vocabulary.
pub fn redact_json_plan_for_policy(raw: &str, policy: &PlanPolicy) -> Option<String> {
    redact_json_plan_for_profile(raw, policy.plan, policy.grammar)
}

/// Mask literal text in a valid JSON plan using an explicit [`PlanProfile`] and [`GrammarProfile`].
pub fn redact_json_plan_for_profile(raw: &str, plan: &PlanProfile, grammar: &GrammarProfile) -> Option<String> {
    redact_json_plan_with(raw, grammar, &PlanVocab::from_profile(plan), true)
}

/// Mask literal text in a compact JSON display property (such as PostgreSQL `JIT` or `Triggers`)
/// using an explicit [`PlanProfile`] and [`GrammarProfile`].
pub fn redact_json_prop_for_profile(raw: &str, plan: &PlanProfile, grammar: &GrammarProfile) -> Option<String> {
    redact_json_plan_with(raw, grammar, &PlanVocab::from_profile(plan), false)
}

/// Mask literal text in a valid JSON plan using the minimal portable default vocabulary.
pub fn redact_json_plan(raw: &str, grammar: &GrammarProfile) -> Option<String> {
    redact_json_plan_with(raw, grammar, &PlanVocab::portable_default(), true)
}

fn redact_json_plan_with(raw: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>, pretty: bool) -> Option<String> {
    if raw.len() > super::MAX_PLAN_BYTES {
        return None;
    }
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with(['{', '[']) {
        return None;
    }
    if !json_depth_within(trimmed.as_bytes(), MAX_JSON_PLAN_DEPTH) {
        return None;
    }
    let mut value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    redact_json_root(&mut value, grammar, vocab, 0);
    if pretty { serde_json::to_string_pretty(&value).ok() } else { serde_json::to_string(&value).ok() }
}

/// Redact a plan expression while preserving standalone `SubPlan <1..=65535>` references identified
/// by the canonical SQL scanner outside string literals and comments, in strictly linear time.
pub fn redact_plan_expression_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    if text.len() > super::MAX_PLAN_BYTES {
        return "…".into();
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let Some(first_bs) = modes[0] else {
        return redact_sql_for_grammar(text, grammar);
    };
    let mut spans = scan_subplan_refs(text, grammar, SqlMode { backslash: first_bs, double_quote });
    if let Some(alt_bs) = modes[1]
        && !spans.is_empty()
    {
        let second = scan_subplan_refs(text, grammar, SqlMode { backslash: alt_bs, double_quote });
        spans.retain(|span| second.contains(span));
    }
    if spans.is_empty() {
        return redact_sql_for_grammar(text, grammar);
    }
    let prefix = unique_subplan_sentinel(text);
    let mut mapped = String::with_capacity(text.len() + spans.len() * (prefix.len() + 8));
    let mut cursor = 0usize;
    let mut originals = Vec::with_capacity(spans.len());
    for (idx, &(start, end)) in spans.iter().enumerate() {
        mapped.push_str(&text[cursor..start]);
        mapped.push_str(&prefix);
        mapped.push_str(&idx.to_string());
        mapped.push_str("END");
        originals.push(&text[start..end]);
        cursor = end;
    }
    mapped.push_str(&text[cursor..]);
    let masked = redact_sql_for_grammar(&mapped, grammar);
    let mut out = String::with_capacity(masked.len());
    let mut pos = 0usize;
    let mut expected_idx = 0usize;
    while let Some(rel) = masked[pos..].find(&prefix) {
        let hit = pos + rel;
        out.push_str(&masked[pos..hit]);
        let after_prefix = hit + prefix.len();
        let Some(end_rel) = masked[after_prefix..].find("END") else {
            return redact_sql_for_grammar(text, grammar);
        };
        let digits = &masked[after_prefix..after_prefix + end_rel];
        let Ok(idx) = digits.parse::<usize>() else {
            return redact_sql_for_grammar(text, grammar);
        };
        if idx != expected_idx || idx >= originals.len() {
            return redact_sql_for_grammar(text, grammar);
        }
        out.push_str(originals[idx]);
        expected_idx += 1;
        pos = after_prefix + end_rel + 3;
    }
    if expected_idx != originals.len() {
        return redact_sql_for_grammar(text, grammar);
    }
    out.push_str(&masked[pos..]);
    out
}

fn scan_subplan_refs(text: &str, grammar: &GrammarProfile, mode: SqlMode) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pending_word: Option<(usize, usize)> = None;
    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        match span {
            RawSpan::Word(word) if word == "SubPlan" => {
                pending_word = Some((start, end));
            }
            RawSpan::Number(_) => {
                if let Some((word_start, word_end)) = pending_word.take()
                    && text.get(word_end..start) == Some(" ")
                    && text[start..end].parse::<u16>().ok().is_some_and(|n| n >= 1)
                {
                    out.push((word_start, end));
                }
            }
            _ => {
                pending_word = None;
            }
        }
        true
    });
    out
}

fn unique_subplan_sentinel(text: &str) -> String {
    const BASE: &str = "__culprit_subplan";
    let mut max_run = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(BASE) {
        let after = pos + rel + BASE.len();
        let run = text[after..].bytes().take_while(|&b| b == b'_').count();
        max_run = max_run.max(run);
        pos = after + run;
    }
    let mut prefix = String::with_capacity(BASE.len() + max_run + 2);
    prefix.push_str(BASE);
    for _ in 0..=max_run {
        prefix.push('_');
    }
    prefix
}

/// Validate a SQL column/parameter type name (e.g. `nvarchar(200)`, `numeric(10, 2)`,
/// `timestamp with time zone`, `integer[]`) via the canonical scanner. Rejects strings, comments,
/// statements, and arbitrary expressions.
pub fn sanitize_sql_type_name(text: &str, grammar: &GrammarProfile, strip_schema: bool) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let first_mode = SqlMode { backslash: modes[0]?, double_quote };
    let first = scan_sql_type_tokens(trimmed, grammar, first_mode)?;
    if let Some(alt_bs) = modes[1] {
        let second = scan_sql_type_tokens(trimmed, grammar, SqlMode { backslash: alt_bs, double_quote })?;
        if first != second {
            return None;
        }
    }
    if strip_schema {
        if let Some(dot) = first.last_dot_outside_parens {
            return Some(trimmed[dot + 1..].trim().to_owned());
        }
    }
    Some(trimmed.to_owned())
}

#[derive(PartialEq, Eq)]
struct SqlTypeScan {
    tokens: usize,
    last_dot_outside_parens: Option<usize>,
}

fn scan_sql_type_tokens(text: &str, grammar: &GrammarProfile, mode: SqlMode) -> Option<SqlTypeScan> {
    let mut valid = true;
    let mut tokens = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut last_dot_outside_parens = None;
    let mut saw_word = false;

    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        tokens += 1;
        if tokens > 32 {
            valid = false;
            return false;
        }
        match span {
            RawSpan::Word(_) | RawSpan::QuotedIdentifier { closed: true, .. } => {
                saw_word = true;
            }
            RawSpan::Number(_) if paren_depth > 0 => {
                if text[start..end].parse::<u32>().ok().is_none_or(|n| n > 65535) {
                    valid = false;
                    return false;
                }
            }
            RawSpan::Punct("(") => paren_depth += 1,
            RawSpan::Punct(")") if paren_depth > 0 => paren_depth -= 1,
            RawSpan::Punct("[") => bracket_depth += 1,
            RawSpan::Punct("]") if bracket_depth > 0 => bracket_depth -= 1,
            RawSpan::Punct(",") if paren_depth > 0 => {}
            RawSpan::Punct(".") if paren_depth == 0 => {
                last_dot_outside_parens = Some(start);
            }
            _ => {
                valid = false;
                return false;
            }
        }
        true
    });

    if valid && saw_word && paren_depth == 0 && bracket_depth == 0 {
        Some(SqlTypeScan { tokens, last_dot_outside_parens })
    } else {
        None
    }
}

/// Redact an EXPLAIN text plan using the engine's declared plan vocabulary.
pub fn redact_text_plan_for_policy(raw: &str, policy: &PlanPolicy) -> String {
    redact_text_plan_for_profile(raw, policy.plan, policy.grammar)
}

/// Redact an EXPLAIN text plan using an explicit [`PlanProfile`] and [`GrammarProfile`].
pub fn redact_text_plan_for_profile(raw: &str, plan: &PlanProfile, grammar: &GrammarProfile) -> String {
    redact_text_plan_with(raw, grammar, &PlanVocab::from_profile(plan))
}

/// Redact an EXPLAIN text plan using the minimal portable default vocabulary.
pub fn redact_text_plan(raw: &str, grammar: &GrammarProfile) -> String {
    redact_text_plan_with(raw, grammar, &PlanVocab::portable_default())
}

/// Validate a schema/table/index/column/alias token using the canonical SQL scanner for `grammar`.
///
/// Keeps only 1..=`max_parts` identifier tokens separated by `.` (plus optional parameter marker
/// when `allow_marker` is set, and optional leading `#`/`##` temp prefix on grammars where `#`
/// does not start a comment). Rejects strings, numbers, comments, paths, and multi-token SQL.
/// When `strip_third_part` is true and there are 3 parts (`db.schema.table`), drops the first part.
pub fn sanitize_scanner_identifier(
    text: &str,
    grammar: &GrammarProfile,
    max_parts: usize,
    strip_third_part: bool,
    allow_marker: bool,
) -> Option<String> {
    if text.is_empty() || text.len() > MAX_IDENTIFIER_BYTES || max_parts == 0 {
        return None;
    }
    if text.contains(['/', '\\']) || text.chars().any(char::is_control) {
        return None;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let first_mode = SqlMode { backslash: modes[0]?, double_quote };
    let first = scan_identifier_parts(text, grammar, first_mode, max_parts, allow_marker)?;
    if let Some(alt_backslash) = modes[1] {
        let second = scan_identifier_parts(
            text,
            grammar,
            SqlMode { backslash: alt_backslash, double_quote },
            max_parts,
            allow_marker,
        )?;
        if first != second {
            return None;
        }
    }
    if strip_third_part && first.len() >= 3 {
        let keep_from = first[first.len() - 2].0;
        Some(text[keep_from..].to_owned())
    } else {
        Some(text.to_owned())
    }
}

/// True iff `text` is a valid SQL identifier (up to `max_parts` dot-separated parts) under `grammar`.
pub fn is_scanner_identifier(text: &str, grammar: &GrammarProfile, max_parts: usize, allow_marker: bool) -> bool {
    sanitize_scanner_identifier(text, grammar, max_parts, false, allow_marker).is_some()
}

fn scan_identifier_parts(
    text: &str,
    grammar: &GrammarProfile,
    mode: SqlMode,
    max_parts: usize,
    allow_marker: bool,
) -> Option<Vec<(usize, usize)>> {
    let mut parts: Vec<(usize, usize)> = Vec::new();
    let mut expect_ident = true;
    let mut pending_hashes = 0usize;
    let mut pending_hash_start = 0usize;
    let mut pending_digit_prefix: Option<(usize, usize)> = None;
    let mut valid = true;
    let allows_temp_hash = grammar.hash_line_comment == HashLineComment::Disabled;

    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        if expect_ident {
            match span {
                RawSpan::Punct("#") if allows_temp_hash && pending_hashes < 2 && pending_digit_prefix.is_none() => {
                    if pending_hashes == 0 {
                        pending_hash_start = start;
                    }
                    pending_hashes += 1;
                }
                RawSpan::Number(num)
                    if pending_hashes == 0
                        && pending_digit_prefix.is_none()
                        && num.ends_with('_')
                        && num.bytes().all(|b| b.is_ascii_digit() || b == b'_') =>
                {
                    pending_digit_prefix = Some((start, end));
                }
                RawSpan::Word(_) => {
                    let part_start = if let Some((prefix_start, prefix_end)) = pending_digit_prefix.take() {
                        if prefix_end != start {
                            valid = false;
                            return false;
                        }
                        prefix_start
                    } else if pending_hashes > 0 {
                        pending_hashes = 0;
                        pending_hash_start
                    } else {
                        start
                    };
                    parts.push((part_start, end));
                    expect_ident = false;
                }
                RawSpan::QuotedIdentifier { closed: true, .. }
                    if pending_hashes == 0 && pending_digit_prefix.is_none() =>
                {
                    parts.push((start, end));
                    expect_ident = false;
                }
                RawSpan::Marker(_)
                    if allow_marker && pending_hashes == 0 && pending_digit_prefix.is_none() && parts.is_empty() =>
                {
                    parts.push((start, end));
                    expect_ident = false;
                }
                _ => {
                    valid = false;
                    return false;
                }
            }
            if parts.len() > max_parts {
                valid = false;
                return false;
            }
        } else {
            match span {
                RawSpan::Punct(".") if !allow_marker || parts.len() < max_parts => {
                    expect_ident = true;
                }
                _ => {
                    valid = false;
                    return false;
                }
            }
        }
        true
    });

    if valid
        && !expect_ident
        && pending_hashes == 0
        && pending_digit_prefix.is_none()
        && !parts.is_empty()
        && parts.len() <= max_parts
    {
        Some(parts)
    } else {
        None
    }
}

/// Strict check for a non-negative plain decimal (digits, optional single `.` with digits on both sides,
/// optional scientific exponent `e[+-]digits`). Rejects NaN, inf, leading signs, hex, and trailing junk.
fn is_plain_decimal(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let int_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == int_start {
        return false;
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == bytes.len() && s.parse::<f64>().is_ok_and(f64::is_finite)
}

fn is_unsigned_int(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_signed_int(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    is_unsigned_int(digits) && s.parse::<i64>().is_ok()
}

pub fn is_hex_hash(s: &str) -> bool {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .is_some_and(|hex| (8..=128).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn is_iso_timestamp(s: &str) -> bool {
    // Accepts canonical UTC timestamps and ISO-8601 date-times like `2026-10-11T07:44:16.82`.
    if crate::time::is_canonical_utc_instant(s) {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 19 || bytes.len() > 35 {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);
    if !(digits(0..4)
        && bytes[4] == b'-'
        && digits(5..7)
        && bytes[7] == b'-'
        && digits(8..10)
        && matches!(bytes[10], b'T' | b' ')
        && digits(11..13)
        && bytes[13] == b':'
        && digits(14..16)
        && bytes[16] == b':'
        && digits(17..19))
    {
        return false;
    }
    let mut rest = &bytes[19..];
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        if frac == 0 || frac > 9 {
            return false;
        }
        rest = &after_dot[frac..];
    }
    match rest {
        b"" | b"Z" => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => [h1, h2, m1, m2].into_iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

pub fn is_server_version(s: &str, allowed_suffixes: &[&str]) -> bool {
    if s.is_empty() || s.len() > 48 {
        return false;
    }
    let (numeric, suffix) = match s.split_once('-') {
        Some((head, tail)) => (head, Some(tail)),
        None => (s, None),
    };
    let mut parts = numeric.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    if !(2..=4).contains(&count) {
        return false;
    }
    match suffix {
        None => true,
        Some(tag) => {
            matches!(tag.to_ascii_lowercase().as_str(), "log" | "standard" | "debug" | "alpine" | "lts")
                || allowed_suffixes.iter().any(|allowed| allowed.eq_ignore_ascii_case(tag))
        }
    }
}

fn is_product_generated_id(s: &str) -> bool {
    if is_signed_int(s) || is_hex_hash(s) {
        return true;
    }
    if let Some((prefix, num)) = s.rsplit_once('_') {
        return !prefix.is_empty()
            && prefix.len() <= 64
            && prefix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && is_unsigned_int(num);
    }
    false
}

fn is_known_operator(op: &str, operators: &[&str]) -> bool {
    let trimmed = op.trim();
    if trimmed.is_empty() {
        return false;
    }
    let candidate = trimmed.strip_prefix("Parallel ").or_else(|| trimmed.strip_prefix("Async ")).unwrap_or(trimmed);
    operators.iter().any(|known| known.eq_ignore_ascii_case(candidate))
}

fn json_depth_within(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max_depth {
                        return false;
                    }
                }
                b'}' | b']' => {
                    let Some(next) = depth.checked_sub(1) else { return false };
                    depth = next;
                }
                _ => {}
            }
        }
    }
    !in_string && depth == 0
}

fn redact_json_root(value: &mut serde_json::Value, grammar: &GrammarProfile, vocab: &PlanVocab<'_>, depth: usize) {
    if depth > MAX_JSON_PLAN_DEPTH {
        *value = serde_json::Value::String("…".into());
        return;
    }
    match value {
        serde_json::Value::Object(map) => redact_json_object(map, grammar, vocab, depth),
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                match item {
                    serde_json::Value::Object(map) => redact_json_object(map, grammar, vocab, depth + 1),
                    serde_json::Value::Array(_) => redact_json_root(item, grammar, vocab, depth + 1),
                    _ => *item = serde_json::Value::String("…".into()),
                }
            }
        }
        _ => *value = serde_json::Value::String("…".into()),
    }
}

fn redact_json_object(
    map: &mut serde_json::Map<String, serde_json::Value>,
    grammar: &GrammarProfile,
    vocab: &PlanVocab<'_>,
    depth: usize,
) {
    if depth > MAX_JSON_PLAN_DEPTH {
        for val in map.values_mut() {
            *val = serde_json::Value::String("…".into());
        }
        return;
    }
    for (key, val) in map.iter_mut() {
        if let Some((_, role)) = vocab.json_keys.iter().find(|(k, _)| *k == key.as_str()) {
            redact_json_value_by_role(val, *role, grammar, vocab, depth + 1);
        } else if let Some((_, allowed)) = vocab.json_enums.iter().find(|(k, _)| *k == key.as_str()) {
            match val {
                serde_json::Value::String(s) if allowed.iter().any(|v| v.eq_ignore_ascii_case(s)) => {}
                serde_json::Value::Null => {}
                _ => *val = serde_json::Value::String("…".into()),
            }
        } else {
            *val = serde_json::Value::String("…".into());
        }
    }
}

fn redact_json_value_by_role(
    val: &mut serde_json::Value,
    role: u8,
    grammar: &GrammarProfile,
    vocab: &PlanVocab<'_>,
    depth: usize,
) {
    match role {
        codes::JSON_CONTAINER => match val {
            serde_json::Value::Object(map) => redact_json_object(map, grammar, vocab, depth),
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    match item {
                        serde_json::Value::Object(map) => redact_json_object(map, grammar, vocab, depth + 1),
                        serde_json::Value::Array(_) => redact_json_value_by_role(item, role, grammar, vocab, depth + 1),
                        _ => *item = serde_json::Value::String("…".into()),
                    }
                }
            }
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_METRIC => match val {
            serde_json::Value::Number(n) if n.as_f64().is_some_and(f64::is_finite) => {}
            serde_json::Value::Bool(_) | serde_json::Value::Null => {}
            serde_json::Value::String(s) if is_measurement(s) => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_BOOL => match val {
            serde_json::Value::Bool(_) | serde_json::Value::Null => {}
            serde_json::Value::String(s) if matches!(s.to_ascii_lowercase().as_str(), "true" | "false") => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_IDENT => match val {
            serde_json::Value::String(s) => {
                *s = sanitize_scanner_identifier(s, grammar, 3, vocab.redact_database_qualifiers, false)
                    .unwrap_or_else(|| "…".into());
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    match item {
                        serde_json::Value::String(s) => {
                            *s = sanitize_scanner_identifier(s, grammar, 3, vocab.redact_database_qualifiers, false)
                                .unwrap_or_else(|| "…".into());
                        }
                        serde_json::Value::Null => {}
                        _ => *item = serde_json::Value::String("…".into()),
                    }
                }
            }
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_PRODUCT_ID => match val {
            serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => {}
            serde_json::Value::String(s) if is_product_generated_id(s) => {}
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_EXPR => match val {
            serde_json::Value::String(s) => {
                let redacted = redact_sql_for_grammar(s, grammar);
                *s = if vocab.redact_database_qualifiers { strip_database(&redacted) } else { redacted };
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    match item {
                        serde_json::Value::String(s) => {
                            let redacted = redact_sql_for_grammar(s, grammar);
                            *s = if vocab.redact_database_qualifiers { strip_database(&redacted) } else { redacted };
                        }
                        serde_json::Value::Null => {}
                        _ => *item = serde_json::Value::String("…".into()),
                    }
                }
            }
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_ENUM_OP => match val {
            serde_json::Value::String(s) if is_known_operator(s, vocab.operators) => {}
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        _ => *val = serde_json::Value::String("…".into()),
    }
}

/// Collect line byte spans `(start, end_without_eol)` linearly across `raw`.
fn line_spans(raw: &str) -> Vec<(usize, usize)> {
    let mut lines = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' { i - 1 } else { i };
            lines.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        let end = if bytes[bytes.len() - 1] == b'\r' { bytes.len() - 1 } else { bytes.len() };
        lines.push((start, end));
    }
    lines
}

/// Mark every line touched by a multi-line or unclosed SQL quote/comment span in ONE linear scanner
/// pass over the full text per backslash mode.
fn mark_multiline_spans(raw: &str, lines: &[(usize, usize)], grammar: &GrammarProfile) -> Vec<bool> {
    let mut marked = vec![false; lines.len()];
    if lines.is_empty() {
        return marked;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    for backslash in modes.into_iter().flatten() {
        let mode = SqlMode { backslash, double_quote };
        let mut cursor = 0usize;
        scan_spanned(raw, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
            let unclosed_or_multiline = match span {
                RawSpan::StringLiteral { closed, .. }
                | RawSpan::DollarString { closed, .. }
                | RawSpan::BlockComment { closed, .. }
                | RawSpan::QuotedIdentifier { closed, .. } => !closed || raw[start..end].contains(['\n', '\r']),
                _ => false,
            };
            if unclosed_or_multiline {
                while cursor + 1 < lines.len() && lines[cursor + 1].0 <= start {
                    cursor += 1;
                }
                let is_unclosed = matches!(
                    span,
                    RawSpan::StringLiteral { closed: false, .. }
                        | RawSpan::DollarString { closed: false, .. }
                        | RawSpan::BlockComment { closed: false, .. }
                        | RawSpan::QuotedIdentifier { closed: false, .. }
                );
                let stop_line = if is_unclosed {
                    lines.len() - 1
                } else {
                    let mut last = cursor;
                    while last + 1 < lines.len() && lines[last + 1].0 < end {
                        last += 1;
                    }
                    last
                };
                for slot in &mut marked[cursor..=stop_line] {
                    *slot = true;
                }
            }
            true
        });
    }
    marked
}

fn redact_text_plan_with(raw: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> String {
    if raw.len() > super::MAX_PLAN_BYTES {
        return "…".into();
    }
    let lines = line_spans(raw);
    if lines.is_empty() {
        return String::new();
    }
    let multiline = mark_multiline_spans(raw, &lines, grammar);
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    let mut in_known_label = false;

    while i < lines.len() {
        if multiline[i] {
            let mut j = i + 1;
            while j < lines.len() && multiline[j] {
                j += 1;
            }
            let block_start = lines[i].0;
            let block_end = lines[j - 1].1;
            let block = &raw[block_start..block_end];
            let first_line = &raw[lines[i].0..lines[i].1];
            let first_body = first_line.trim_start();
            let indent = &first_line[..first_line.len() - first_body.len()];
            let redacted = if let Some((key, _)) = first_body.split_once(": ") {
                if is_known_text_label(key.trim(), vocab.text_labels) {
                    let prefix_len = indent.len() + key.len() + 2;
                    let value_block = &block[prefix_len..];
                    format!("{indent}{key}: {}", redact_sql_for_grammar(value_block, grammar))
                } else {
                    format!("{indent}…")
                }
            } else if starts_with_known_operator_prefix(first_body, vocab) {
                redact_sql_for_grammar(block, grammar)
            } else {
                format!("{indent}…")
            };
            out.push(redacted);
            in_known_label = false;
            i = j;
            continue;
        }

        let line = &raw[lines[i].0..lines[i].1];
        let (rendered, opens_label) = redact_single_text_line(line, grammar, vocab, in_known_label);
        out.push(rendered);
        in_known_label = opens_label;
        i += 1;
    }

    out.join("\n")
}

fn is_known_text_label(key: &str, labels: &[&str]) -> bool {
    if labels.iter().any(|known| known.eq_ignore_ascii_case(key)) {
        return true;
    }
    // Tree-prefixed label such as `-> Filter`.
    if let Some(after_arrow) = key.strip_prefix("->")
        && labels.iter().any(|known| known.eq_ignore_ascii_case(after_arrow.trim()))
    {
        return true;
    }
    // Parallel worker label such as `Worker 0`.
    if let Some(rest) = key.strip_prefix("Worker ")
        && is_unsigned_int(rest)
    {
        return true;
    }
    false
}

fn strip_tree_prefix(body: &str) -> &str {
    let mut s = body;
    loop {
        if let Some(rest) = s.strip_prefix("->") {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix("|--").or_else(|| s.strip_prefix("`--")) {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix('|') {
            s = rest.trim_start();
        } else {
            break;
        }
    }
    s
}

fn starts_with_known_operator_prefix(body: &str, vocab: &PlanVocab<'_>) -> bool {
    let trimmed = strip_tree_prefix(body);
    let candidate = trimmed.strip_prefix("Parallel ").or_else(|| trimmed.strip_prefix("Async ")).unwrap_or(trimmed);
    for op in vocab.operators {
        if let Some(rest) = strip_ascii_prefix(candidate, op)
            && (rest.is_empty() || rest.starts_with([' ', '(']))
        {
            return true;
        }
    }
    for label in vocab.text_labels {
        if let Some(rest) = strip_ascii_prefix(candidate, label)
            && rest.starts_with(": ")
        {
            return true;
        }
    }
    // Plan sub-section headers like `SubPlan 1`, `InitPlan 1 (returns $0)`, `CTE orders_cte`.
    if let Some(rest) = candidate.strip_prefix("SubPlan ")
        && is_unsigned_int(rest.trim())
    {
        return true;
    }
    if let Some(rest) = candidate.strip_prefix("InitPlan ")
        && rest.split_whitespace().next().is_some_and(is_unsigned_int)
    {
        return true;
    }
    if candidate.starts_with("CTE ") && !candidate.contains(": ") {
        return true;
    }
    false
}

fn strip_ascii_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

/// Redact one single line known not to be inside any multi-line quote or comment.
/// Returns `(redacted_line, allows_sql_continuation_on_next_line)`.
fn redact_single_text_line(
    line: &str,
    grammar: &GrammarProfile,
    vocab: &PlanVocab<'_>,
    in_known_label: bool,
) -> (String, bool) {
    let body = line.trim_start();
    if body.is_empty() {
        return (line.to_owned(), false);
    }
    let indent = &line[..line.len() - body.len()];

    if let Some(at) = find_trailing_figures(line, grammar, vocab.trailing_metric_keys) {
        let prefix = &line[..at];
        if starts_with_known_operator_prefix(prefix.trim_start(), vocab) {
            return (format!("{}{}", redact_sql_for_grammar(prefix, grammar), &line[at..]), false);
        }
        return (format!("{indent}…"), false);
    }

    if let Some((key, value)) = body.split_once(": ") {
        let trimmed_key = key.trim();
        if let Some((_, code)) = vocab.text_measures.iter().find(|(m, _)| m.eq_ignore_ascii_case(trimmed_key)) {
            if matches_measure_grammar(value, *code) {
                return (line.to_owned(), false);
            }
            return (format!("{indent}{key}: …"), false);
        }
        if is_known_text_label(trimmed_key, vocab.text_labels) {
            return (format!("{indent}{key}: {}", redact_sql_for_grammar(value, grammar)), true);
        }
        // Fail closed on any unrecognized `Key: value` line (never keep arbitrary keys verbatim).
        return (format!("{indent}…"), false);
    }

    if let Some(header) = body.strip_suffix(':') {
        let trimmed_header = header.trim();
        if vocab.text_measures.iter().any(|(m, _)| m.eq_ignore_ascii_case(trimmed_header))
            || is_known_text_label(trimmed_header, vocab.text_labels)
        {
            return (line.to_owned(), false);
        }
        return (format!("{indent}…"), false);
    }

    if starts_with_known_operator_prefix(body, vocab) {
        return (redact_sql_for_grammar(line, grammar), false);
    }

    // Wrapped SQL predicate continuation immediately below a validated expression label
    // (for example `  AND (col = 1)` below `  Filter: ...`).
    if in_known_label && is_sql_continuation_start(body) {
        return (redact_sql_for_grammar(line, grammar), true);
    }

    (format!("{indent}…"), false)
}

fn is_sql_continuation_start(body: &str) -> bool {
    body.starts_with(['(', ')'])
        || ["AND ", "OR ", "NOT ", "WHEN ", "THEN ", "ELSE ", "END"]
            .iter()
            .any(|kw| strip_ascii_prefix(body, kw).is_some())
}

fn find_trailing_figures(line: &str, grammar: &GrammarProfile, metric_keys: &[&str]) -> Option<usize> {
    if metric_keys.is_empty() {
        return None;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let first =
        find_trailing_figures_in_mode(line, grammar, SqlMode { backslash: modes[0]?, double_quote }, metric_keys)?;
    if let Some(alt_backslash) = modes[1] {
        let second = find_trailing_figures_in_mode(
            line,
            grammar,
            SqlMode { backslash: alt_backslash, double_quote },
            metric_keys,
        )?;
        if first != second {
            return None;
        }
    }
    Some(first)
}

fn find_trailing_figures_in_mode(
    line: &str,
    grammar: &GrammarProfile,
    mode: SqlMode,
    metric_keys: &[&str],
) -> Option<usize> {
    let mut paren_depth = 0usize;
    let mut candidate = None;
    let mut valid_prefix = true;
    scan_spanned(line, ScanOptions::for_redact_mode(grammar, mode), |start, _end, span| {
        match span {
            RawSpan::StringLiteral { closed: false, .. }
            | RawSpan::QuotedIdentifier { closed: false, .. }
            | RawSpan::DollarString { closed: false, .. }
            | RawSpan::BlockComment { closed: false, .. } => {
                valid_prefix = false;
                return false;
            }
            RawSpan::Punct("(") => {
                if paren_depth == 0 && candidate.is_none() && is_trailing_plan_figures(&line[start..], metric_keys) {
                    candidate = Some(start);
                    return false;
                }
                paren_depth += 1;
            }
            RawSpan::Punct(")") => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            _ => {}
        }
        true
    });
    if valid_prefix { candidate } else { None }
}

fn is_trailing_plan_figures(tail: &str, metric_keys: &[&str]) -> bool {
    let mut rest = tail.trim_end_matches(' ');
    if rest.is_empty() || rest.contains('\t') {
        return false;
    }
    while !rest.is_empty() {
        if !rest.starts_with('(') {
            return false;
        }
        let Some(close) = rest.find(')') else {
            return false;
        };
        let group = &rest[..=close];
        if group != "(never executed)" {
            if !["(cost=", "(actual ", "(rows="].iter().any(|prefix| group.starts_with(prefix)) {
                return false;
            }
            let inner = &rest[1..close];
            if inner.contains(['(', '\t', '\r', '\n']) {
                return false;
            }
            let mut tokens = inner.split(' ').filter(|token| !token.is_empty()).peekable();
            if tokens.peek() == Some(&"actual") {
                tokens.next();
            }
            let mut saw_pair = false;
            let mut seen_keys: Vec<&str> = Vec::new();
            for token in tokens {
                let Some((key, value)) = token.split_once('=') else {
                    return false;
                };
                if !metric_keys.contains(&key) || seen_keys.contains(&key) {
                    return false;
                }
                if !is_valid_trailing_metric_value(key, value) {
                    return false;
                }
                seen_keys.push(key);
                saw_pair = true;
            }
            if !saw_pair {
                return false;
            }
        }
        let after = &rest[close + 1..];
        let trimmed = after.trim_start_matches(' ');
        if !trimmed.is_empty() && trimmed.len() == after.len() {
            return false;
        }
        rest = trimmed;
    }
    true
}

fn is_valid_trailing_metric_value(key: &str, value: &str) -> bool {
    match key {
        "cost" | "time" => match value.split_once("..") {
            Some((start, end)) => is_plain_decimal(start) && is_plain_decimal(end),
            None => is_plain_decimal(value),
        },
        "rows" => is_plain_decimal(value),
        "width" | "loops" => is_unsigned_int(value),
        _ => false,
    }
}

/// Strict closed value grammars for EXPLAIN text `MEASURES` lines.
fn matches_measure_grammar(value: &str, code: u8) -> bool {
    let v = value.trim();
    if v.contains(['\t', '\r', '\n']) {
        return false;
    }
    match code {
        codes::MEASURE_EMPTY => v.is_empty(),
        codes::MEASURE_COUNT => is_unsigned_int(v),
        codes::MEASURE_SIGNED_INT => is_signed_int(v),
        codes::MEASURE_NUMBER => is_plain_decimal(v),
        codes::MEASURE_TIME_MS => v.strip_suffix(" ms").is_some_and(is_plain_decimal),
        codes::MEASURE_STORAGE_TIME => is_plain_decimal(v) || v.strip_suffix(" ms").is_some_and(is_plain_decimal),
        codes::MEASURE_SIZE => is_size_value(v),
        codes::MEASURE_BUFFERS => is_buffers_value(v),
        codes::MEASURE_SORT_METHOD => is_sort_method_value(v),
        codes::MEASURE_HEAP_BLOCKS => is_key_uint_pairs(v, &["exact", "lossy"]),
        codes::MEASURE_BATCHES => is_batches_value(v),
        codes::MEASURE_IO_TIMINGS => is_io_timings_value(v),
        codes::MEASURE_JIT_OPTIONS => is_jit_options_value(v),
        codes::MEASURE_JIT_TIMING => is_jit_timing_value(v),
        codes::MEASURE_CACHE_STATS => is_cache_stats_value(v),
        codes::MEASURE_WAL => is_key_uint_pairs(v, &["records", "fpi", "bytes"]),
        _ => false,
    }
}

fn is_size_value(v: &str) -> bool {
    if is_plain_decimal(v) {
        return true;
    }
    let unit_at = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(unit_at);
    let rest = unit.trim_start_matches(' ');
    is_plain_decimal(number) && unit.len() - rest.len() <= 1 && SIZE_UNITS.contains(&rest)
}

fn is_key_uint_pairs(v: &str, allowed_keys: &[&str]) -> bool {
    let mut count = 0usize;
    for token in v.split(' ').filter(|s| !s.is_empty()) {
        let Some((key, num)) = token.split_once('=') else { return false };
        if !allowed_keys.contains(&key) || !is_unsigned_int(num) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_buffers_value(v: &str) -> bool {
    let mut segments = 0usize;
    for segment in v.split(", ") {
        let mut tokens = segment.split(' ').filter(|s| !s.is_empty());
        let Some(kind) = tokens.next() else { return false };
        if !matches!(kind, "shared" | "local" | "temp") {
            return false;
        }
        let mut pairs = 0usize;
        for token in tokens {
            let Some((key, num)) = token.split_once('=') else { return false };
            if !matches!(key, "hit" | "read" | "dirtied" | "written") || !is_unsigned_int(num) {
                return false;
            }
            pairs += 1;
        }
        if pairs == 0 {
            return false;
        }
        segments += 1;
    }
    segments > 0
}

fn is_sort_method_value(v: &str) -> bool {
    let Some((method, storage_part)) = v.split_once("  ") else { return false };
    if !SORT_METHODS.contains(&method.trim()) {
        return false;
    }
    let Some((kind, size)) = storage_part.trim().split_once(": ") else { return false };
    matches!(kind, "Memory" | "Disk") && is_size_value(size)
}

fn is_batches_value(v: &str) -> bool {
    let mut parts = v.split("  ").map(str::trim).filter(|s| !s.is_empty());
    let Some(first) = parts.next() else { return false };
    if !is_uint_with_optional_originally(first) {
        return false;
    }
    for part in parts {
        let Some((label, val)) = part.split_once(": ") else { return false };
        let ok = match label {
            "Batches" | "Buckets" => is_uint_with_optional_originally(val),
            "Memory Usage" | "Disk Usage" => is_size_value(val),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn is_uint_with_optional_originally(s: &str) -> bool {
    if is_unsigned_int(s) {
        return true;
    }
    if let Some((head, tail)) = s.split_once(" (originally ")
        && let Some(orig) = tail.strip_suffix(')')
    {
        return is_unsigned_int(head) && is_unsigned_int(orig);
    }
    false
}

fn is_io_timings_value(v: &str) -> bool {
    let mut segments = 0usize;
    for segment in v.split(", ") {
        let mut tokens = segment.split(' ').filter(|s| !s.is_empty()).peekable();
        if matches!(tokens.peek(), Some(&"shared" | &"local" | &"temp")) {
            tokens.next();
        }
        let mut pairs = 0usize;
        for token in tokens {
            let Some((key, num)) = token.split_once('=') else { return false };
            if !matches!(key, "read" | "write") || !is_plain_decimal(num) {
                return false;
            }
            pairs += 1;
        }
        if pairs == 0 {
            return false;
        }
        segments += 1;
    }
    segments > 0
}

fn is_jit_options_value(v: &str) -> bool {
    let mut count = 0usize;
    for entry in v.split(", ") {
        let Some((name, flag)) = entry.split_once(' ') else { return false };
        if !matches!(name, "Inlining" | "Optimization" | "Expressions" | "Deforming")
            || !matches!(flag, "true" | "false")
        {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_jit_timing_value(v: &str) -> bool {
    let mut count = 0usize;
    for entry in v.split(", ") {
        let Some((name, rest)) = entry.split_once(' ') else { return false };
        if !matches!(name, "Generation" | "Deform" | "Inlining" | "Optimization" | "Emission" | "Total") {
            return false;
        }
        if !rest.strip_suffix(" ms").is_some_and(is_plain_decimal) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_cache_stats_value(v: &str) -> bool {
    let mut parts = v.split("  ").map(str::trim).filter(|s| !s.is_empty());
    let Some(first) = parts.next() else { return false };
    if !is_unsigned_int(first) {
        return false;
    }
    for part in parts {
        let Some((label, val)) = part.split_once(": ") else { return false };
        let ok = match label {
            "Hits" | "Misses" | "Evictions" | "Overflows" => is_unsigned_int(val),
            "Memory Usage" => is_size_value(val),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}
