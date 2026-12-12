//! Allow-list, fail-closed redaction of portable JSON and text plan formats.

use crate::sql::qualifiers::{CLAUSE_TERMINATORS, Position, Tok, TokKind, apply_qualifier_edits, qualifier_edits};
use crate::{
    GrammarProfile, PlanPolicy, PlanProfile,
    dialect::{HashLineComment, SqlMode, is_forbidden_identifier_char},
    sql::{
        redact_expression_for_grammar,
        scanner::{RawSpan, ScanOptions, scan_spanned},
    },
};

pub use crate::dialect::{MAX_IDENTIFIER_COMPONENT_BYTES, is_unicode_format_char, is_valid_quoted_identifier_content};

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

    // JSON and display properties use the same value grammars. Codes are distinct from
    // both tables' structural roles so a key cannot change type by changing its carrier.
    pub const METRIC_UINT: u8 = 17;
    pub const METRIC_DECIMAL: u8 = 18;
    pub const METRIC_SIZE: u8 = 19;
    pub const METRIC_PERCENT: u8 = 20;
    pub const METRIC_DURATION: u8 = 21;

    // EXPLAIN JSON key roles.
    pub const JSON_CONTAINER: u8 = 1;
    pub const JSON_IDENT: u8 = 3;
    pub const JSON_PRODUCT_ID: u8 = 4;
    pub const JSON_EXPR: u8 = 5;
    pub const JSON_ENUM_OP: u8 = 6;
    pub const JSON_BOOL: u8 = 7;
    pub const JSON_DESCRIPTION: u8 = 8;
    pub const JSON_PRODUCT_IDS: u8 = 9;
    pub const JSON_STATEMENT: u8 = 10;

    // Plan / PlanNode display property key roles.
    pub const PROP_IDENT: u8 = 2;
    pub const PROP_TIMESTAMP: u8 = 3;
    pub const PROP_EXPR: u8 = 4;
    pub const PROP_BOOL: u8 = 5;
    pub const PROP_PRUNING_RATIO: u8 = 6;
    pub const PROP_SIGNED_INT: u8 = 7;
    pub const PROP_HEX_HASH: u8 = 8;
    pub const PROP_VERSION: u8 = 9;
    pub const PROP_JSON: u8 = 10;

    // EXPLAIN text operator-line syntax families.
    pub const TEXT_SYNTAX_NONE: u8 = 0;
    pub const TEXT_SYNTAX_COSTED_TREE: u8 = 1;
    pub const TEXT_SYNTAX_ARROW_TREE: u8 = 2;
    pub const TEXT_SYNTAX_BAR_TREE: u8 = 3;
    pub const TEXT_SYNTAX_PARENTHESIZED: u8 = 4;
}

use plan_redaction_codes as codes;

use super::buffer::MAX_JSON_PLAN_DEPTH;

/// Maximum byte length of a full dotted identifier accepted by [`sanitize_scanner_identifier`].
const MAX_IDENTIFIER_BYTES: usize = 1024;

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
    ident_keep_parts: usize,
    text_syntax: u8,
    sensitive_operators: &'a [&'a str],
    synthetic_targets: &'a [&'a str],
    table_operators: &'a [&'a str],
    safe_descriptions: &'a [&'a str],
    object_labels: &'a [&'a str],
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
            ident_keep_parts: usize::from(profile.plan_ident_keep_parts.max(1)),
            text_syntax: profile.plan_text_syntax,
            sensitive_operators: profile.plan_sensitive_operators,
            synthetic_targets: profile.plan_synthetic_targets,
            table_operators: profile.plan_table_operators,
            safe_descriptions: profile.plan_safe_descriptions,
            object_labels: profile.plan_object_labels,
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
            ident_keep_parts: 2,
            text_syntax: codes::TEXT_SYNTAX_COSTED_TREE,
            sensitive_operators: &[],
            synthetic_targets: &[],
            table_operators: &[],
            safe_descriptions: &[],
            object_labels: &[],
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
    ("Cost", codes::METRIC_DECIMAL),
    ("Filter", codes::JSON_EXPR),
    ("Hash Cond", codes::JSON_EXPR),
    ("Index Cond", codes::JSON_EXPR),
    ("Join Filter", codes::JSON_EXPR),
    ("Merge Cond", codes::JSON_EXPR),
    ("Node Type", codes::JSON_ENUM_OP),
    ("Output", codes::JSON_EXPR),
    ("Plan", codes::JSON_CONTAINER),
    ("Plan Rows", codes::METRIC_UINT),
    ("Plans", codes::JSON_CONTAINER),
    ("Rows", codes::METRIC_UINT),
    ("Time", codes::METRIC_DURATION),
];

/// Recognition for existing consumers. An individual plan field must also match its role.
pub fn is_measurement(value: &str) -> bool {
    [codes::METRIC_SIZE, codes::METRIC_PERCENT, codes::METRIC_DURATION]
        .into_iter()
        .any(|role| matches_plan_metric(role, value))
}

/// Apply the grammar declared by the producing engine to a plan display value.
pub fn matches_plan_metric(role: u8, value: &str) -> bool {
    match role {
        codes::METRIC_UINT => is_unsigned_int(value) && value.parse::<u64>().is_ok(),
        codes::METRIC_DECIMAL => is_plain_decimal(value),
        codes::METRIC_SIZE => is_size_value(value),
        codes::METRIC_PERCENT => {
            let percent = value.strip_suffix('%').map_or(value, |n| n.strip_suffix(' ').unwrap_or(n));
            is_plain_decimal(percent) && percent.parse::<f64>().is_ok_and(|n| n <= 100.0)
        }
        codes::METRIC_DURATION => is_decimal_with_unit(value, &["ms", "us", "s"]),
        _ => false,
    }
}

fn matches_json_metric(role: u8, value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(n) => matches_plan_metric(role, &n.to_string()),
        serde_json::Value::String(s) => matches_plan_metric(role, s),
        serde_json::Value::Null => true,
        _ => false,
    }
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
    let mut value = super::buffer::explain(trimmed).ok()?;
    redact_json_root(&mut value, grammar, vocab, 0);
    if pretty { serde_json::to_string_pretty(&value).ok() } else { serde_json::to_string(&value).ok() }
}

/// Replace any closed quoted identifier token whose decoded content fails the shared Class-1
/// predicate ([`is_valid_quoted_identifier_content`]) in any active grammar mode with `…`.
fn mask_invalid_quoted_identifiers<'a>(text: &'a str, grammar: &GrammarProfile) -> std::borrow::Cow<'a, str> {
    let mut bad_spans: Vec<(usize, usize)> = Vec::new();
    let mut scan_mode = |mode: SqlMode| {
        scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
            if matches!(span, RawSpan::QuotedIdentifier { closed: true, .. })
                && !grammar.is_valid_quoted_identifier_token(&text[start..end])
            {
                bad_spans.push((start, end));
            }
            true
        });
    };
    if grammar.modes.is_empty() {
        let double_quote = crate::sql::redact::double_quote_for(grammar, false);
        for backslash in crate::sql::redact::redact_backslash_modes(grammar).into_iter().flatten() {
            scan_mode(SqlMode { backslash, double_quote });
        }
    } else {
        for &mode in grammar.modes {
            scan_mode(mode);
        }
    }
    if bad_spans.is_empty() {
        return std::borrow::Cow::Borrowed(text);
    }
    bad_spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(bad_spans.len());
    for (s, e) in bad_spans {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (s, e) in merged {
        out.push_str(&text[cursor..s]);
        out.push('…');
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    std::borrow::Cow::Owned(out)
}

/// Redact a plan expression while preserving standalone `SubPlan <1..=65535>` references identified
/// by the canonical SQL scanner outside string literals and comments, in strictly linear time.
pub fn redact_plan_expression_for_grammar(text: &str, grammar: &GrammarProfile) -> String {
    if text.len() > super::MAX_PLAN_BYTES {
        return "…".into();
    }
    let sanitized = mask_invalid_quoted_identifiers(text, grammar);
    let text = sanitized.as_ref();
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let Some(first_bs) = modes[0] else {
        return redact_expression_for_grammar(text, grammar);
    };
    let mut spans = scan_subplan_refs(text, grammar, SqlMode { backslash: first_bs, double_quote });
    if let Some(alt_bs) = modes[1]
        && !spans.is_empty()
    {
        let second = scan_subplan_refs(text, grammar, SqlMode { backslash: alt_bs, double_quote });
        spans = intersect_sorted_spans(&spans, &second);
    }
    if spans.is_empty() {
        return redact_expression_for_grammar(text, grammar);
    }
    let prefix = fixed_subplan_sentinel(text);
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
    let masked = redact_expression_for_grammar(&mapped, grammar);
    let mut out = String::with_capacity(masked.len());
    let mut pos = 0usize;
    let mut expected_idx = 0usize;
    while let Some(rel) = masked[pos..].find(&prefix) {
        let hit = pos + rel;
        out.push_str(&masked[pos..hit]);
        let after_prefix = hit + prefix.len();
        let Some(end_rel) = masked[after_prefix..].find("END") else {
            return redact_expression_for_grammar(text, grammar);
        };
        let digits = &masked[after_prefix..after_prefix + end_rel];
        let Ok(idx) = digits.parse::<usize>() else {
            return redact_expression_for_grammar(text, grammar);
        };
        if idx != expected_idx || idx >= originals.len() {
            return redact_expression_for_grammar(text, grammar);
        }
        out.push_str(originals[idx]);
        expected_idx += 1;
        pos = after_prefix + end_rel + 3;
    }
    if expected_idx != originals.len() {
        return redact_expression_for_grammar(text, grammar);
    }
    out.push_str(&masked[pos..]);
    out
}

fn scan_subplan_refs(text: &str, grammar: &GrammarProfile, mode: SqlMode) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pending_word: Option<(usize, usize)> = None;
    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        match span {
            RawSpan::Word("SubPlan") => {
                pending_word = Some((start, end));
            }
            RawSpan::Whitespace(ws) if ws == " " && pending_word.is_some() => {}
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

fn intersect_sorted_spans(a: &[(usize, usize)], b: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    out
}

fn parse_ascii_hex_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 8 {
        return None;
    }
    let mut value = 0u32;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        value = (value << 4) | u32::from(digit);
    }
    Some(value)
}

/// Choose a fixed 22-byte identifier-shaped sentinel (`__culprit_sp_XXXXXXXX_`) guaranteed absent
/// from `text`, in one strictly O(N) linear scan with zero input-steerable retries.
pub fn find_subplan_sentinel_with_stats(text: &str) -> (String, usize) {
    // Two valid occurrences of `__culprit_sp_XXXXXXXX_` can share at most their boundary `_`
    // (`__culprit_sp_00000000__culprit_sp_00000001_`), so the minimum stride between distinct
    // occurrences is 21 bytes. By the pigeonhole principle, `text` contains at most
    // `text.len() / 21` occurrences, so `slots = text.len() / 21 + 2` always leaves an unused slot.
    const PREFIX: &str = "__culprit_sp_";
    const MIN_STRIDE: usize = 21;
    let slots = text.len() / MIN_STRIDE + 2;
    let mut used = vec![false; slots];
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(PREFIX) {
        let hit = pos + rel;
        let hex_start = hit + PREFIX.len();
        let hex_end = hex_start + 8;
        if hex_end < bytes.len()
            && bytes[hex_end] == b'_'
            && let Some(n) = parse_ascii_hex_u32(&bytes[hex_start..hex_end])
        {
            let idx = n as usize;
            if idx < slots {
                used[idx] = true;
            }
        }
        // The only proper suffix of `__culprit_sp_` that is also a prefix is its trailing `_`,
        // so advancing by `PREFIX.len() - 1` (12 bytes) never skips a self-overlapping prefix or
        // an overlapped 21-byte occurrence while scanning strictly O(N).
        pos = hit + PREFIX.len() - 1;
    }
    let chosen = used.iter().position(|&taken| !taken).expect("pigeonhole guarantees an unused slot");
    (format!("{PREFIX}{chosen:08x}_"), 1)
}

fn fixed_subplan_sentinel(text: &str) -> String {
    find_subplan_sentinel_with_stats(text).0
}

/// Validate a SQL column/parameter type name (e.g. `nvarchar(200)`, `numeric(10, 2)`,
/// `timestamp with time zone`, `integer[]`) via the canonical scanner. Rejects strings, comments,
/// statements, and arbitrary expressions.
pub fn sanitize_sql_type_name(text: &str, grammar: &GrammarProfile, strip_schema: bool) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(is_forbidden_identifier_char) {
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
    let keep = if strip_schema { 1 } else { crate::sql::qualifiers::relation_parts(grammar) };
    if first.dots.len() >= keep {
        let start = first.dots[first.dots.len() - keep] + 1;
        return Some(trimmed[start..].trim().to_owned());
    }
    Some(trimmed.to_owned())
}

#[derive(PartialEq, Eq)]
struct SqlTypeScan {
    tokens: usize,
    dots: Vec<usize>,
}

enum TypeToken<'a> {
    Name(&'a str),
    Dot(usize),
    Size,
    Punct(&'a str),
}

fn scan_sql_type_tokens(text: &str, grammar: &GrammarProfile, mode: SqlMode) -> Option<SqlTypeScan> {
    use TypeToken::{Dot, Name, Punct, Size};

    let mut tokens = Vec::new();
    let mut valid = true;
    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        let raw = &text[start..end];
        let token = match span {
            RawSpan::Whitespace(_) => return true,
            RawSpan::Word(_) if raw.len() <= MAX_IDENTIFIER_COMPONENT_BYTES => Name(raw),
            RawSpan::QuotedIdentifier { closed: true, .. } if grammar.is_valid_quoted_identifier_token(raw) => {
                Name(raw)
            }
            RawSpan::Number(_) if raw.bytes().all(|b| b.is_ascii_digit()) && raw.parse::<u16>().is_ok() => Size,
            RawSpan::Punct(".") => Dot(start),
            RawSpan::Punct("(" | ")" | "," | "[" | "]") => Punct(raw),
            _ => {
                valid = false;
                return false;
            }
        };
        tokens.push(token);
        valid = tokens.len() <= 32;
        valid
    });
    if !valid {
        return None;
    }

    let [Name(base), tail @ ..] = tokens.as_slice() else { return None };
    let mut rest = tail;
    let mut dots = Vec::new();
    while let [Dot(dot), Name(_), tail @ ..] = rest {
        dots.push(*dot);
        rest = tail;
    }
    while let [head @ .., Punct("["), Punct("]")] = rest {
        rest = head;
    }
    // A user-defined type occupies one identifier chain. Only known built-in spellings
    // can consume additional words or native modifiers.
    if dots.len() > 3 || (!rest.is_empty() && (!dots.is_empty() || !valid_type_suffix(base, rest))) {
        return None;
    }
    Some(SqlTypeScan { tokens: tokens.len(), dots })
}

fn valid_type_suffix(base: &str, rest: &[TypeToken<'_>]) -> bool {
    use TypeToken::{Name, Punct, Size};

    let lower = base.to_ascii_lowercase();
    let (base, rest) = match (lower.as_str(), rest) {
        ("double", [Name(next)]) => return next.eq_ignore_ascii_case("precision"),
        ("bit" | "char" | "character", [Name(next), tail @ ..]) if next.eq_ignore_ascii_case("varying") => {
            ("varying", tail)
        }
        (base, tail) => (base, tail),
    };
    let rest = match rest {
        [Punct("("), Size, Punct(")"), tail @ ..]
            if matches!(
                base,
                "char"
                    | "character"
                    | "nchar"
                    | "nvarchar"
                    | "varchar"
                    | "binary"
                    | "varbinary"
                    | "bit"
                    | "varying"
                    | "numeric"
                    | "decimal"
                    | "float"
                    | "datetime2"
                    | "datetimeoffset"
                    | "time"
                    | "timestamp"
                    | "timestamptz"
                    | "interval"
            ) =>
        {
            tail
        }
        [Punct("("), Size, Punct(","), Size, Punct(")")] => return matches!(base, "decimal" | "numeric"),
        [Punct("("), Name(max), Punct(")")] => {
            return max.eq_ignore_ascii_case("max") && matches!(base, "nvarchar" | "varchar" | "varbinary");
        }
        other => other,
    };
    match rest {
        [] => true,
        [Name(prep), Name(time), Name(zone)] if matches!(base, "time" | "timestamp") => {
            (prep.eq_ignore_ascii_case("with") || prep.eq_ignore_ascii_case("without"))
                && time.eq_ignore_ascii_case("time")
                && zone.eq_ignore_ascii_case("zone")
        }
        [Name(modifier)] if matches!(base, "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint") => {
            modifier.eq_ignore_ascii_case("unsigned") || modifier.eq_ignore_ascii_case("signed")
        }
        _ => false,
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
/// When `strip_third_part` is true and there are 3 or more parts (`db.schema.table`), keeps the last 2 parts.
pub fn sanitize_scanner_identifier(
    text: &str,
    grammar: &GrammarProfile,
    max_parts: usize,
    strip_third_part: bool,
    allow_marker: bool,
) -> Option<String> {
    let keep_parts = if strip_third_part { 2 } else { max_parts };
    sanitize_scanner_identifier_keep(text, grammar, max_parts, keep_parts, allow_marker)
}

/// Validate a dotted SQL identifier via the canonical scanner for a closed plan name slot
/// (relation, index, or alias position) and retain at most the trailing `keep_parts` segments,
/// stripping leading server/database qualifiers cleanly.
pub fn sanitize_scanner_identifier_keep(
    text: &str,
    grammar: &GrammarProfile,
    max_parts: usize,
    keep_parts: usize,
    allow_marker: bool,
) -> Option<String> {
    if keep_parts == 0 {
        return None;
    }
    let first = validated_identifier_parts(text, grammar, max_parts, allow_marker)?;
    if first.len() > keep_parts {
        let keep_from = first[first.len() - keep_parts].0;
        Some(text[keep_from..].to_owned())
    } else {
        Some(text.to_owned())
    }
}

fn validated_identifier_parts(
    text: &str,
    grammar: &GrammarProfile,
    max_parts: usize,
    allow_marker: bool,
) -> Option<Vec<(usize, usize)>> {
    if text.is_empty() || text.len() > MAX_IDENTIFIER_BYTES || max_parts == 0 {
        return None;
    }
    if text.contains(['/', '\\']) || text.chars().any(is_forbidden_identifier_char) {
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
    Some(first)
}

/// Validate a dotted SQL object/procedure/index identifier from a deadlock graph under `grammar`
/// and collapse leading server/database qualifiers to one `….` placeholder while preserving
/// unprefixed two-part built-in qualifiers (such as `main`/`temp`) when `keep_parts == 1`.
/// Idempotent on already-prefixed `….` names; returns `None` for empty, malformed,
/// empty-component, double-prefixed, control/BiDi/line-separator, path-like, or multi-token inputs.
pub(crate) fn sanitize_deadlock_identifier(text: &str, grammar: &GrammarProfile, keep_parts: usize) -> Option<String> {
    if keep_parts == 0 || text.is_empty() {
        return None;
    }
    let (had_prefix, rest) = match text.strip_prefix("….") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let first = validated_identifier_parts(rest, grammar, 4, false)?;
    if first.iter().any(|&(start, end)| crate::dialect::lexical::clean_identifier(&rest[start..end]).is_empty()) {
        return None;
    }
    if !had_prefix && keep_parts == 1 && first.len() == 2 {
        let lead = crate::dialect::lexical::clean_identifier(&rest[first[0].0..first[0].1]);
        if grammar.redact_two_part_builtin_qualifiers.iter().any(|b| b.eq_ignore_ascii_case(&lead)) {
            return Some(rest.to_owned());
        }
    }
    if first.len() > keep_parts {
        let keep_from = first[first.len() - keep_parts].0;
        Some(format!("….{}", &rest[keep_from..]))
    } else if had_prefix {
        Some(format!("….{rest}"))
    } else {
        Some(rest.to_owned())
    }
}

/// Validate a single format-delimited (Class-1) SQL identifier component (`SqlIdent`, JSON
/// single-name identifier key, Showplan bracketed attribute, or decoded quoted identifier token):
/// delegates to [`is_valid_quoted_identifier_content`] (non-empty, within
/// [`MAX_IDENTIFIER_COMPONENT_BYTES`], and free of Unicode `Cc`, `Cf`, `U+2028`, and `U+2029`).
pub fn is_valid_decoded_plan_ident(raw: &str) -> bool {
    is_valid_quoted_identifier_content(raw)
}

/// Render a single decoded plan identifier for text/label output under the engine's declared
/// regular-identifier grammar ([`GrammarProfile::render_identifier`]): regular names stay bare,
/// everything else is emitted inside `grammar.quote_strict`.
pub fn format_plan_ident_for_grammar(name: &str, grammar: &GrammarProfile) -> String {
    grammar.render_identifier(name).unwrap_or_else(|_| "…".to_owned())
}

/// Render a [`crate::PlanRelationName`] for text/label output, quoting every non-plain component
/// with `grammar.quote_strict` before joining with `.`.
pub fn format_plan_relation_for_grammar(relation: &crate::PlanRelationName, grammar: &GrammarProfile) -> String {
    relation
        .catalog
        .iter()
        .chain(&relation.schema)
        .chain(std::iter::once(&relation.relation))
        .map(|part| format_plan_ident_for_grammar(part.as_str(), grammar))
        .collect::<Vec<_>>()
        .join(".")
}

impl PlanProfile {
    pub fn fact_values(&self, field: &str) -> &'static [&'static str] {
        self.plan_fact_enums.iter().find(|(k, _)| *k == field).map_or(&[], |(_, vals)| *vals)
    }

    pub fn declared_fact(&self, field: &str, value: &str) -> Option<String> {
        let trimmed = value.trim();
        self.fact_values(field).iter().any(|allowed| allowed.eq_ignore_ascii_case(trimmed)).then(|| trimmed.to_owned())
    }
}

impl super::PlanNode {
    /// Display names are SQL tokens. Validate them as a whole before removing
    /// leading private qualifiers, keeping their original quoting intact.
    pub(crate) fn projected_labels(
        &self,
        grammar: &GrammarProfile,
        plan: &PlanProfile,
    ) -> (Option<String>, Option<String>) {
        let keep = usize::from(plan.plan_ident_keep_parts.max(1));
        let object = self.object.as_deref().and_then(|v| sanitize_scanner_identifier_keep(v, grammar, 4, keep, true));
        let index = self.index.as_deref().and_then(|v| {
            sanitize_scanner_identifier_keep(v, grammar, 2, keep.min(2), false)
                .or_else(|| plan.declared_fact("synthetic_index", v))
        });
        (object, index)
    }

    /// Structured names are decoded components. Retain the permitted fields
    /// without reinterpreting punctuation inside an individual component.
    pub fn redact_names(&mut self, grammar: &GrammarProfile, plan: &PlanProfile) {
        (self.object, self.index) = self.projected_labels(grammar, plan);
        let names = &mut self.names;
        names.relation = names.relation.as_ref().and_then(|r| sanitize_plan_relation_name(r, plan));
        names.partition_parent = names.partition_parent.as_ref().and_then(|r| sanitize_plan_relation_name(r, plan));
        names.index = names.index.take().filter(|i| is_valid_decoded_plan_ident(i.as_str()));
        names.alias = names.alias.take().filter(|a| is_valid_decoded_plan_ident(a.as_str()));
    }
}

/// Sanitize a typed [`crate::PlanRelationName`] under `plan`'s identifier-keeping rule:
/// always strips `catalog`, strips `schema` on single-part engines (`plan_ident_keep_parts <= 1`),
/// and validates surviving decoded `SqlIdent` components.
pub fn sanitize_plan_relation_name(
    relation: &crate::PlanRelationName,
    plan: &PlanProfile,
) -> Option<crate::PlanRelationName> {
    if !is_valid_decoded_plan_ident(relation.relation.as_str()) {
        return None;
    }
    let schema = if plan.plan_ident_keep_parts >= 2 {
        relation.schema.as_ref().filter(|s| is_valid_decoded_plan_ident(s.as_str())).cloned()
    } else {
        None
    };
    Some(crate::PlanRelationName { catalog: None, schema, relation: relation.relation.clone() })
}

/// Sanitize a [`super::PlanIndexHint`] in place using the shared decoded identifier rules.
pub fn sanitize_plan_index_hint(hint: &mut super::PlanIndexHint, plan: &PlanProfile) {
    hint.target = hint.target.as_ref().and_then(|target| sanitize_plan_relation_name(target, plan));
    hint.equality.retain(|c| is_valid_decoded_plan_ident(c.as_str()));
    hint.inequality.retain(|c| is_valid_decoded_plan_ident(c.as_str()));
    hint.include.retain(|c| is_valid_decoded_plan_ident(c.as_str()));
}

/// True iff `value` is a canonical subplan header (`SubPlan <u16 >= 1>`,
/// `InitPlan <u16 >= 1> [(returns $<u16>, ...)]`, or `CTE <single_ident>`).
pub fn is_valid_subplan_name(value: &str, grammar: &GrammarProfile) -> bool {
    let trimmed = value.trim();
    if let Some(cte_name) = trimmed.strip_prefix("CTE ") {
        return is_scanner_identifier(cte_name, grammar, 1, false);
    }
    if let Some(num_str) = trimmed.strip_prefix("SubPlan ") {
        return num_str.parse::<u16>().ok().is_some_and(|n| n >= 1);
    }
    let Some(rest) = trimmed.strip_prefix("InitPlan ") else { return false };
    let (num_str, tail) = rest.split_once(' ').map_or((rest, ""), |(n, t)| (n, t));
    if num_str.parse::<u16>().ok().is_none_or(|n| n == 0) {
        return false;
    }
    if tail.is_empty() {
        return true;
    }
    let Some(returns) = tail.strip_prefix("(returns ").and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    let mut count = 0usize;
    for part in returns.split(',') {
        let Some(param_num) = part.trim().strip_prefix('$') else { return false };
        if param_num.is_empty() || !param_num.bytes().all(|b| b.is_ascii_digit()) || param_num.parse::<u16>().is_err() {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// True iff a digit-leading scanner token is a single bounded unquoted identifier token for a
/// closed plan name slot (relation, index, or alias position): ASCII word characters only, at most
/// `MAX_IDENTIFIER_COMPONENT_BYTES` bytes, and at least one ASCII letter (rejecting pure digits,
/// underscore-grouped digits, decimals, signed exponents, and any punctuation or whitespace).
fn is_name_slot_digit_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_IDENTIFIER_COMPONENT_BYTES
        && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && token.bytes().any(|b| b.is_ascii_alphabetic())
}

fn take_scanner_identifier_prefix<'a>(
    text: &'a str,
    grammar: &GrammarProfile,
    max_parts: usize,
    keep_parts: usize,
) -> Option<(String, &'a str)> {
    if text.is_empty() || max_parts == 0 || keep_parts == 0 {
        return None;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let first_mode = SqlMode { backslash: modes[0]?, double_quote };
    let (parts, consumed_end) = scan_identifier_prefix_in_mode(text, grammar, first_mode, max_parts)?;
    if let Some(alt_backslash) = modes[1] {
        let second = scan_identifier_prefix_in_mode(
            text,
            grammar,
            SqlMode { backslash: alt_backslash, double_quote },
            max_parts,
        )?;
        if (parts.as_slice(), consumed_end) != (second.0.as_slice(), second.1) {
            return None;
        }
    }
    let raw = &text[..consumed_end];
    if raw.len() > MAX_IDENTIFIER_BYTES || raw.contains(['/', '\\']) || raw.chars().any(is_forbidden_identifier_char) {
        return None;
    }
    let stripped = if parts.len() > keep_parts {
        let keep_from = parts[parts.len() - keep_parts].0;
        text[keep_from..consumed_end].to_owned()
    } else {
        raw.to_owned()
    };
    Some((stripped, &text[consumed_end..]))
}

fn scan_identifier_prefix_in_mode(
    text: &str,
    grammar: &GrammarProfile,
    mode: SqlMode,
    max_parts: usize,
) -> Option<(Vec<(usize, usize)>, usize)> {
    let mut parts: Vec<(usize, usize)> = Vec::new();
    let mut expect_ident = true;
    let mut pending_hashes = 0usize;
    let mut pending_hash_start = 0usize;
    let mut consumed_end = 0usize;
    let mut valid = true;
    let allows_temp_hash = grammar.hash_line_comment == HashLineComment::Disabled;

    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        if expect_ident {
            match span {
                RawSpan::Punct("#") if allows_temp_hash && pending_hashes < 2 => {
                    if pending_hashes == 0 {
                        pending_hash_start = start;
                    }
                    pending_hashes += 1;
                }
                RawSpan::Number(num) if pending_hashes == 0 && is_name_slot_digit_token(num) => {
                    if !parts.is_empty() && start != consumed_end + 1 {
                        valid = false;
                        return false;
                    }
                    parts.push((start, end));
                    consumed_end = end;
                    expect_ident = false;
                }
                RawSpan::Word(_) => {
                    let part_start = if pending_hashes > 0 {
                        pending_hashes = 0;
                        pending_hash_start
                    } else {
                        start
                    };
                    if end - part_start > MAX_IDENTIFIER_COMPONENT_BYTES
                        || (!parts.is_empty() && part_start != consumed_end + 1)
                    {
                        valid = false;
                        return false;
                    }
                    parts.push((part_start, end));
                    consumed_end = end;
                    expect_ident = false;
                }
                RawSpan::QuotedIdentifier { closed: true, .. }
                    if pending_hashes == 0 && grammar.is_valid_quoted_identifier_token(&text[start..end]) =>
                {
                    if !parts.is_empty() && start != consumed_end + 1 {
                        valid = false;
                        return false;
                    }
                    parts.push((start, end));
                    consumed_end = end;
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
                RawSpan::Punct(".") if start == consumed_end => {
                    expect_ident = true;
                }
                RawSpan::Number(num)
                    if start == consumed_end
                        && parts.len() < max_parts
                        && num.strip_prefix('.').is_some_and(is_name_slot_digit_token) =>
                {
                    parts.push((start + 1, end));
                    consumed_end = end;
                }
                RawSpan::Whitespace(_) | RawSpan::Punct("(" | ")" | ",") => {
                    return false;
                }
                _ => {
                    valid = false;
                    return false;
                }
            }
        }
        true
    });

    if valid && !expect_ident && pending_hashes == 0 && !parts.is_empty() && parts.len() <= max_parts {
        Some((parts, consumed_end))
    } else {
        None
    }
}

/// Consume one balanced `(...)` SQL expression starting at byte 0 of `text`, verifying that all
/// scanner modes agree on the closing `)` and that no string/comment stays unclosed.
fn take_balanced_parens<'a>(text: &'a str, grammar: &GrammarProfile) -> Option<(&'a str, &'a str)> {
    if !text.starts_with('(') {
        return None;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let first = scan_balanced_parens_in_mode(text, grammar, SqlMode { backslash: modes[0]?, double_quote })?;
    if let Some(alt_backslash) = modes[1] {
        let second = scan_balanced_parens_in_mode(text, grammar, SqlMode { backslash: alt_backslash, double_quote })?;
        if first != second {
            return None;
        }
    }
    Some((&text[..first], &text[first..]))
}

fn scan_balanced_parens_in_mode(text: &str, grammar: &GrammarProfile, mode: SqlMode) -> Option<usize> {
    let mut depth = 0usize;
    let mut close_end = None;
    let mut valid = true;
    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |_start, end, span| {
        match span {
            RawSpan::StringLiteral { closed: false, .. }
            | RawSpan::QuotedIdentifier { closed: false, .. }
            | RawSpan::DollarString { closed: false, .. }
            | RawSpan::BlockComment { closed: false, .. } => {
                valid = false;
                return false;
            }
            RawSpan::Punct("(") => {
                depth += 1;
                if depth > crate::sql::MAX_REDACT_PAREN_DEPTH {
                    valid = false;
                    return false;
                }
            }
            RawSpan::Punct(")") => {
                let Some(next) = depth.checked_sub(1) else {
                    valid = false;
                    return false;
                };
                depth = next;
                if depth == 0 {
                    close_end = Some(end);
                    return false;
                }
            }
            _ => {}
        }
        true
    });
    if valid { close_end } else { None }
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
    let mut valid = true;
    let allows_temp_hash = grammar.hash_line_comment == HashLineComment::Disabled;

    scan_spanned(text, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        if expect_ident {
            match span {
                RawSpan::Punct("#") if allows_temp_hash && pending_hashes < 2 => {
                    if pending_hashes == 0 {
                        pending_hash_start = start;
                    }
                    pending_hashes += 1;
                }
                RawSpan::Number(num) if pending_hashes == 0 && is_name_slot_digit_token(num) => {
                    parts.push((start, end));
                    expect_ident = false;
                }
                RawSpan::Word(_) => {
                    let part_start = if pending_hashes > 0 {
                        pending_hashes = 0;
                        pending_hash_start
                    } else {
                        start
                    };
                    if end - part_start > MAX_IDENTIFIER_COMPONENT_BYTES {
                        valid = false;
                        return false;
                    }
                    parts.push((part_start, end));
                    expect_ident = false;
                }
                RawSpan::QuotedIdentifier { closed: true, .. }
                    if pending_hashes == 0 && grammar.is_valid_quoted_identifier_token(&text[start..end]) =>
                {
                    parts.push((start, end));
                    expect_ident = false;
                }
                RawSpan::Marker(_) if allow_marker && pending_hashes == 0 && parts.is_empty() => {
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
                RawSpan::Number(num)
                    if parts.len() < max_parts && num.strip_prefix('.').is_some_and(is_name_slot_digit_token) =>
                {
                    parts.push((start + 1, end));
                }
                _ => {
                    valid = false;
                    return false;
                }
            }
        }
        true
    });

    if valid && !expect_ident && pending_hashes == 0 && !parts.is_empty() && parts.len() <= max_parts {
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

pub fn is_signed_int(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    is_unsigned_int(digits) && s.parse::<i64>().is_ok_and(|value| value.to_string() == s)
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

fn is_product_generated_id(value: &serde_json::Value, operators: &[&str]) -> bool {
    if value.is_i64() {
        return true;
    }
    let Some(s) = value.as_str() else { return false };
    is_signed_int(s)
        || s.rsplit_once('_').is_some_and(|(op, index)| {
            operators.contains(&op) && is_unsigned_int(index) && index.parse::<u64>().is_ok()
        })
}

fn is_known_operator(op: &str, operators: &[&str]) -> bool {
    let trimmed = op.trim();
    if trimmed.is_empty() {
        return false;
    }
    let candidate = trimmed.strip_prefix("Parallel ").or_else(|| trimmed.strip_prefix("Async ")).unwrap_or(trimmed);
    operators.iter().any(|known| known.eq_ignore_ascii_case(candidate))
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
        map.clear();
        return;
    }
    let op = json_operator(map, vocab);
    // Undeclared key names can carry the same private data as their values.
    map.retain(|key, val| {
        if let Some((_, role)) = vocab.json_keys.iter().find(|(k, _)| *k == key.as_str()) {
            if *role == codes::JSON_DESCRIPTION {
                let public = op.zip(val.as_str()).and_then(|(op, text)| operator_description(op, text, grammar, vocab));
                *val = serde_json::Value::String(public.unwrap_or_else(|| "…".into()));
            } else {
                redact_json_value_by_role(val, *role, grammar, vocab, depth + 1);
            }
        } else if let Some((_, allowed)) = vocab.json_enums.iter().find(|(k, _)| *k == key.as_str()) {
            match val {
                serde_json::Value::String(s) if allowed.iter().any(|v| v.eq_ignore_ascii_case(s)) => {}
                serde_json::Value::Null => {}
                _ => *val = serde_json::Value::String("…".into()),
            }
        } else {
            return false;
        }
        true
    });
}

// Only one declared, known operator can establish the meaning of its description.
fn json_operator<'a>(map: &serde_json::Map<String, serde_json::Value>, vocab: &PlanVocab<'a>) -> Option<&'a str> {
    let mut keys =
        vocab.json_keys.iter().filter(|(_, role)| *role == codes::JSON_ENUM_OP).filter_map(|(key, _)| map.get(*key));
    let name = keys.next()?.as_str()?;
    if keys.next().is_some() {
        return None;
    }
    vocab.operators.iter().copied().find(|op| op.eq_ignore_ascii_case(name))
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
        codes::METRIC_UINT
        | codes::METRIC_DECIMAL
        | codes::METRIC_SIZE
        | codes::METRIC_PERCENT
        | codes::METRIC_DURATION => {
            if !matches_json_metric(role, val) {
                *val = serde_json::Value::String("…".into());
            }
        }
        codes::JSON_BOOL => match val {
            serde_json::Value::Bool(_) | serde_json::Value::Null => {}
            serde_json::Value::String(s) if matches!(s.to_ascii_lowercase().as_str(), "true" | "false") => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_IDENT => match val {
            serde_json::Value::String(s) => {
                if !is_valid_decoded_plan_ident(s) {
                    *s = "…".into();
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    match item {
                        serde_json::Value::String(s) => {
                            if !is_valid_decoded_plan_ident(s) {
                                *s = "…".into();
                            }
                        }
                        serde_json::Value::Null => {}
                        _ => *item = serde_json::Value::String("…".into()),
                    }
                }
            }
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_PRODUCT_ID => {
            if !val.is_null() && !is_product_generated_id(val, vocab.operators) {
                *val = serde_json::Value::String("…".into());
            }
        }
        codes::JSON_PRODUCT_IDS => match val {
            serde_json::Value::Array(items) => {
                for item in items {
                    if !is_product_generated_id(item, vocab.operators) {
                        *item = serde_json::Value::String("…".into());
                    }
                }
            }
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_STATEMENT => match val {
            serde_json::Value::String(text) => *text = crate::sql::redact_sql_for_grammar(text, grammar),
            serde_json::Value::Null => {}
            _ => *val = serde_json::Value::String("…".into()),
        },
        codes::JSON_EXPR => match val {
            serde_json::Value::String(s) => {
                *s = redact_expression_for_grammar(s, grammar);
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    match item {
                        serde_json::Value::String(s) => {
                            *s = redact_expression_for_grammar(s, grammar);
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

/// Collect line byte spans `(start, end_without_eol)` linearly across `raw`, splitting on `\r\n`,
/// `\n`, lone `\r`, vertical tab (`\x0b`), form feed (`\x0c`), NUL (`\0`), U+0085 (NEL),
/// U+2028 (Line Separator), and U+2029 (Paragraph Separator).
fn line_spans(raw: &str) -> Vec<(usize, usize)> {
    let mut lines = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let sep_len = match bytes[i] {
            b'\n' | b'\x0b' | b'\x0c' | b'\0' => 1,
            b'\r' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                }
            }
            0xC2 if bytes.get(i + 1) == Some(&0x85) => 2,
            0xE2 if bytes.get(i + 1) == Some(&0x80) && matches!(bytes.get(i + 2), Some(&0xA8) | Some(&0xA9)) => 3,
            _ => 0,
        };
        if sep_len > 0 {
            lines.push((start, i));
            i += sep_len;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push((start, bytes.len()));
    }
    lines
}

/// Collect sorted, disjoint inclusive line ranges `(start_line, end_line)` for every multi-line or
/// unclosed SQL quote/comment span across all backslash modes of `grammar`.
///
/// Only genuinely overlapping ranges (`next.start <= cur.end`) are merged; merely adjacent ranges
/// (`next.start == cur.end + 1`) stay separate so consecutive spans never bleed across line
/// boundaries.
fn collect_multiline_span_ranges(raw: &str, lines: &[(usize, usize)], grammar: &GrammarProfile) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    if lines.is_empty() {
        return ranges;
    }
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    for backslash in modes.into_iter().flatten() {
        let mode = SqlMode { backslash, double_quote };
        let mut cursor = 0usize;
        scan_spanned(raw, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
            let closed = match span {
                RawSpan::StringLiteral { closed, .. }
                | RawSpan::DollarString { closed, .. }
                | RawSpan::BlockComment { closed, .. }
                | RawSpan::QuotedIdentifier { closed, .. } => closed,
                _ => return true,
            };
            while cursor + 1 < lines.len() && lines[cursor + 1].0 <= start {
                cursor += 1;
            }
            let stop_line = if !closed {
                lines.len() - 1
            } else {
                let mut last = cursor;
                while last + 1 < lines.len() && lines[last + 1].0 < end {
                    last += 1;
                }
                last
            };
            if !closed || stop_line > cursor {
                ranges.push((cursor, stop_line));
            }
            true
        });
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    merged
}

/// Parenthesis depth of `expr` when every backslash mode agrees. `None` when a mode
/// disagrees, a quote or block comment stays open, or a `)` has no match.
fn open_paren_depth(expr: &str, initial: usize, grammar: &GrammarProfile) -> Option<usize> {
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let depth_in = |backslash| -> Option<usize> {
        let mut depth = initial;
        let mut valid = true;
        scan_spanned(
            expr,
            ScanOptions::for_redact_mode(grammar, SqlMode { backslash, double_quote }),
            |_start, _end, span| {
                match span {
                    RawSpan::StringLiteral { closed: false, .. }
                    | RawSpan::QuotedIdentifier { closed: false, .. }
                    | RawSpan::DollarString { closed: false, .. }
                    | RawSpan::BlockComment { closed: false, .. } => {
                        valid = false;
                        return false;
                    }
                    RawSpan::Punct("(") => depth += 1,
                    RawSpan::Punct(")") => {
                        if depth == 0 {
                            valid = false;
                            return false;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
                true
            },
        );
        valid.then_some(depth)
    };
    let first = depth_in(modes[0]?)?;
    if let Some(alt) = modes[1]
        && depth_in(alt)? != first
    {
        return None;
    }
    Some(first)
}

/// One physical line, extended through every overlapping multiline quote or comment.
/// Keeping these ranges intact lets the SQL scanner resume at a known token boundary.
struct PlanTextBlock {
    start: usize,
    first_line_end: usize,
    end: usize,
    spans_lines_or_unclosed: bool,
}

fn plan_text_blocks<'a>(
    lines: &'a [(usize, usize)],
    ranges: &'a [(usize, usize)],
) -> impl Iterator<Item = PlanTextBlock> + 'a {
    let mut next = 0;
    let mut spans = ranges.iter().copied().peekable();
    std::iter::from_fn(move || {
        let (start, first_line_end) = *lines.get(next)?;
        let span = spans.next_if(|&(first, _)| first == next);
        let last = span.map_or(next, |(_, end)| end);
        next = last + 1;
        Some(PlanTextBlock { start, first_line_end, end: lines[last].1, spans_lines_or_unclosed: span.is_some() })
    })
}

/// Consume whole blocks while the label's expression has an open parenthesis.
/// Each byte contributes to the depth once per grammar mode, even across many line comments.
fn extend_open_expression(
    raw: &str,
    block: &mut PlanTextBlock,
    blocks: &mut impl Iterator<Item = PlanTextBlock>,
    grammar: &GrammarProfile,
    vocab: &PlanVocab<'_>,
) {
    let line = &raw[block.start..block.first_line_end];
    let Some((key, value)) = line.trim_start().split_once(": ") else { return };
    if !is_known_text_label(key.trim(), vocab) {
        return;
    }
    let mut start = block.first_line_end - value.len();
    let mut depth = 0;
    while let Some(open @ 1..) = open_paren_depth(&raw[start..block.end], depth, grammar) {
        let Some(next) = blocks.next() else { break };
        depth = open;
        start = next.start;
        block.end = next.end;
    }
}

fn redact_text_plan_with(raw: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> String {
    if raw.len() > super::MAX_PLAN_BYTES {
        return "…".into();
    }
    let lines = line_spans(raw);
    if lines.is_empty() {
        return String::new();
    }
    let ranges = collect_multiline_span_ranges(raw, &lines, grammar);
    let mut out = Vec::with_capacity(lines.len());
    let mut blocks = plan_text_blocks(&lines, &ranges);
    let mut in_known_label = false;
    while let Some(mut region) = blocks.next() {
        let initial_end = region.end;
        extend_open_expression(raw, &mut region, &mut blocks, grammar, vocab);
        let continued = region.end != initial_end;
        let first_line = &raw[region.start..region.first_line_end];
        if region.spans_lines_or_unclosed || continued {
            let block = &raw[region.start..region.end];
            let first_body = first_line.trim_start();
            let indent = &first_line[..first_line.len() - first_body.len()];
            let redacted = if block.as_bytes().contains(&b'\0') {
                format!("{indent}…")
            } else if let Some((key, _)) = first_body.split_once(": ") {
                if is_object_text_label(key.trim(), vocab) {
                    let prefix_len = indent.len() + key.len() + 2;
                    let value_block = &block[prefix_len..];
                    redact_object_label_list(value_block, grammar, vocab.ident_keep_parts)
                        .map_or_else(|| format!("{indent}…"), |val| format!("{indent}{key}: {val}"))
                } else if is_known_text_label(key.trim(), vocab) {
                    let prefix_len = indent.len() + key.len() + 2;
                    let value_block = &block[prefix_len..];
                    redact_text_plan_expression(value_block, grammar, vocab)
                        .map_or_else(|| format!("{indent}…"), |val| format!("{indent}{key}: {val}"))
                } else {
                    format!("{indent}…")
                }
            } else if expression_contains_disallowed_colon(block, grammar) {
                format!("{indent}…")
            } else if let Some(rendered) = redact_operator_line_with_figures(block, grammar, vocab) {
                rendered
            } else {
                format!("{indent}…")
            };
            out.push(redacted);
            in_known_label = continued;
            continue;
        }

        let (rendered, opens_label) = redact_single_text_line(first_line, grammar, vocab, in_known_label);
        out.push(rendered);
        in_known_label = opens_label;
    }

    out.join("\n")
}

/// Redact a text-plan SQL expression value: withhold (`None`) on NUL or any disallowed colon,
/// strip leading server/database qualifiers on the raw token stream BEFORE masking using the
/// owner's `ident_keep_parts` rule, then mask SQL literals/comments.
fn redact_text_plan_expression(expr: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    if expr.as_bytes().contains(&b'\0') || expression_contains_disallowed_colon(expr, grammar) {
        return None;
    }
    let stripped = strip_expression_db_qualifiers(expr, grammar, vocab.ident_keep_parts)?;
    let redacted = redact_expression_for_grammar(&stripped, grammar);
    if redacted.chars().any(|c| matches!(c, '\0' | '\x0b' | '\x0c' | '\u{0085}' | '\u{2028}' | '\u{2029}')) {
        return None;
    }
    Some(redacted)
}

fn is_object_text_label(key: &str, vocab: &PlanVocab<'_>) -> bool {
    vocab.object_labels.iter().any(|known| known.eq_ignore_ascii_case(key))
}

fn redact_object_label_list(value: &str, grammar: &GrammarProfile, keep_parts: usize) -> Option<String> {
    let mut rest = value.trim();
    if rest.is_empty() || rest.contains(['\r', '\n', '\0']) {
        return None;
    }
    let mut items = Vec::new();
    loop {
        let (item, after) = take_scanner_identifier_prefix(rest, grammar, 4, keep_parts)?;
        items.push(item);
        let after = after.trim_start();
        if after.is_empty() {
            break;
        }
        let next = after.strip_prefix(',')?.trim_start();
        if next.is_empty() {
            return None;
        }
        rest = next;
    }
    Some(items.join(", "))
}

/// When `grammar` supports both `Backslash::Escapes` and `Backslash::Literal` and `expr` contains
/// `\`, return the earliest byte offset where the two backslash readings diverge on any token span
/// (matching `redact_stream`'s fail-closed truncation to `…`). Returns `expr.len()` when all
/// backslash readings agree throughout or `grammar` has a single backslash mode.
fn find_backslash_divergence_cut(expr: &str, grammar: &GrammarProfile) -> usize {
    let [Some(bs0), Some(bs1)] = crate::sql::redact::redact_backslash_modes(grammar) else {
        return expr.len();
    };
    if !expr.as_bytes().contains(&b'\\') {
        return expr.len();
    }
    let mut dq_modes: Vec<crate::dialect::DoubleQuote> = Vec::new();
    for m in grammar.modes {
        if !dq_modes.contains(&m.double_quote) {
            dq_modes.push(m.double_quote);
        }
    }
    if dq_modes.is_empty() {
        dq_modes.push(crate::sql::redact::double_quote_for(grammar, false));
    }
    let mut min_cut = expr.len();
    for dq in dq_modes {
        let scan = |backslash| {
            let mut spans = Vec::new();
            scan_spanned(
                expr,
                ScanOptions::for_redact_mode(grammar, SqlMode { backslash, double_quote: dq }),
                |start, end, span| {
                    let closed = match span {
                        RawSpan::StringLiteral { closed, .. }
                        | RawSpan::QuotedIdentifier { closed, .. }
                        | RawSpan::DollarString { closed, .. }
                        | RawSpan::BlockComment { closed, .. } => closed,
                        _ => true,
                    };
                    spans.push((start, end, std::mem::discriminant(&span), closed));
                    true
                },
            );
            spans
        };
        let a = scan(bs0);
        let b = scan(bs1);
        let mut idx = 0usize;
        while idx < a.len() && idx < b.len() {
            if a[idx] != b[idx] {
                min_cut = min_cut.min(a[idx].0.min(b[idx].0));
                break;
            }
            idx += 1;
        }
        if idx == a.len() && idx < b.len() {
            min_cut = min_cut.min(b[idx].0);
        } else if idx == b.len() && idx < a.len() {
            min_cut = min_cut.min(a[idx].0);
        }
    }
    min_cut
}

/// Strip leading server/database qualifier components from dotted identifier chains on the raw
/// SQL token stream BEFORE masking, skipping comments like whitespace:
/// - relation targets (`FROM`/`JOIN`/`STRAIGHT_JOIN`/`INTO`/`UPDATE`/`TABLE`, `USING` not followed
///   by `(`, including through `,`, `ONLY`, `LATERAL`, and an opening parenthesis of the same table
///   list), type targets (after `::`, after `AS` inside `CAST`), function calls (`chain(`),
///   wildcards (`chain.*`), and composite field access before one or more `)` followed by `.` keep
///   at most `keep_parts` parts (`1` for `table`, `2` for `schema.table`);
/// - plain column references keep at most `keep_parts + 1` parts (`2` for `table.col`, `3` for
///   `schema.table.col`);
/// - dropped leading qualifiers of any length (including empty parts `db..table`, `db..*`) become
///   ONE `…` placeholder (`….public.orders.id`, `….*`) and pass through idempotently on a second
///   pass; closed quoted identifiers failing [`is_valid_quoted_identifier_content`] become `…`;
/// - backstop: returns `None` (withhold expression) on unclosed strings/comments, mode
///   disagreement, unclassifiable tokens or dangling dots in a chain, or if a post-strip
///   verification pass still finds any required edits.
pub fn strip_expression_db_qualifiers(expr: &str, grammar: &GrammarProfile, keep_parts: usize) -> Option<String> {
    if expr.len() > super::MAX_PLAN_BYTES || expr.as_bytes().contains(&b'\0') {
        return None;
    }
    let keep_parts = keep_parts.max(1);
    let cut = find_backslash_divergence_cut(expr, grammar);
    let truncated = cut < expr.len();
    let working = &expr[..cut];
    if truncated && working.is_empty() {
        return Some("…".to_owned());
    }
    let edits = compute_qualifier_edits(working, grammar, keep_parts)?;
    if edits.is_empty() && !truncated {
        return Some(expr.to_owned());
    }
    let mut out = apply_qualifier_edits(working, &edits)?;
    if truncated && !out.ends_with('…') {
        out.push('…');
    }
    // Backstop verification: re-scan stripped output and withhold if any chain still exceeds its
    // cap, retains an empty part, retains an invalid quoted identifier, or fails across modes.
    let verify = compute_qualifier_edits(&out, grammar, keep_parts)?;
    if !verify.is_empty() {
        return None;
    }
    Some(out)
}

fn compute_qualifier_edits(
    expr: &str,
    grammar: &GrammarProfile,
    keep_parts: usize,
) -> Option<Vec<(usize, usize, &'static str)>> {
    let modes = grammar.modes;
    if modes.is_empty() {
        return compute_qualifier_edits_in_mode(
            expr,
            grammar,
            SqlMode {
                backslash: crate::dialect::Backslash::Literal,
                double_quote: crate::dialect::DoubleQuote::Identifier,
            },
            keep_parts,
        );
    }
    let first = compute_qualifier_edits_in_mode(expr, grammar, modes[0], keep_parts)?;
    for &mode in &modes[1..] {
        let next = compute_qualifier_edits_in_mode(expr, grammar, mode, keep_parts)?;
        if next != first {
            return None;
        }
    }
    Some(first)
}

fn compute_qualifier_edits_in_mode(
    expr: &str,
    grammar: &GrammarProfile,
    mode: SqlMode,
    keep_parts: usize,
) -> Option<Vec<(usize, usize, &'static str)>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RawKind<'a> {
        Word(&'a str),
        QuotedIdent,
        InvalidQuotedIdent,
        DoubleQuoted,
        NumberNoDot,
        NumberWithDot,
        NumberLeadingDot,
        NumberTrailingDot,
        QuestionPlaceholder,
        Ellipsis,
        Dot,
        DoubleColon,
        LParen,
        RParen,
        Comma,
        Star,
        Semicolon,
        Other,
        Unclassifiable,
    }
    #[derive(Clone, Copy)]
    struct RawTok<'a> {
        start: usize,
        end: usize,
        kind: RawKind<'a>,
    }

    let mut raw_tokens: Vec<RawTok<'_>> = Vec::new();
    let mut saw_unclosed = false;
    scan_spanned(expr, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
        match span {
            RawSpan::Whitespace(_) | RawSpan::BlockComment { closed: true, .. } | RawSpan::LineComment { .. } => {
                return true;
            }
            RawSpan::StringLiteral { closed: false, .. }
            | RawSpan::QuotedIdentifier { closed: false, .. }
            | RawSpan::DollarString { closed: false, .. }
            | RawSpan::BlockComment { closed: false, .. } => {
                saw_unclosed = true;
                return false;
            }
            RawSpan::Punct(p) if !p.is_empty() && p.bytes().all(|b| b == b'.') => {
                for offset in 0..p.len() {
                    raw_tokens.push(RawTok { start: start + offset, end: start + offset + 1, kind: RawKind::Dot });
                }
                return true;
            }
            _ => {}
        }
        let kind = match span {
            RawSpan::Word(w) => RawKind::Word(w),
            RawSpan::QuotedIdentifier { closed: true, .. } => {
                if grammar.is_valid_quoted_identifier_token(&expr[start..end]) {
                    RawKind::QuotedIdent
                } else {
                    RawKind::InvalidQuotedIdent
                }
            }
            RawSpan::StringLiteral { quote: '"', closed: true, .. } => RawKind::DoubleQuoted,
            RawSpan::Number(raw) => {
                if raw.starts_with('.') {
                    RawKind::NumberLeadingDot
                } else if raw.ends_with('.') {
                    RawKind::NumberTrailingDot
                } else if raw.as_bytes().contains(&b'.') {
                    RawKind::NumberWithDot
                } else {
                    RawKind::NumberNoDot
                }
            }
            RawSpan::Punct("?") | RawSpan::Marker("?") => RawKind::QuestionPlaceholder,
            RawSpan::Punct("…") => RawKind::Ellipsis,
            RawSpan::Punct("::") => RawKind::DoubleColon,
            RawSpan::Punct("(") => RawKind::LParen,
            RawSpan::Punct(")") => RawKind::RParen,
            RawSpan::Punct(",") => RawKind::Comma,
            RawSpan::Punct("*") => RawKind::Star,
            RawSpan::Punct(p) if p.as_bytes().contains(&b'.') => RawKind::Unclassifiable,
            RawSpan::Semicolon => RawKind::Semicolon,
            RawSpan::OpaqueText(_) => RawKind::Unclassifiable,
            _ => RawKind::Other,
        };
        raw_tokens.push(RawTok { start, end, kind });
        true
    });
    if saw_unclosed {
        return None;
    }

    // Resolve dot-bearing numeric spans into `Dot` + `NumberPart`/`ChainPart` whenever they
    // participate in a dotted chain (e.g. `prod_db.2026orders.k`, `prod_db..2026orders`,
    // `2026.orders`), while leaving standalone decimal literals (`SELECT .5`, `THEN 1.5`,
    // `1. FROM t`, `1. + 2`) as `Other`. Likewise, `?` and `…` only join chains when adjacent to `.`.
    let is_plain_decimal_tail = |tail: &str| -> bool {
        let bytes = tail.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == 0 {
            return false;
        }
        if idx == bytes.len() {
            return true;
        }
        if matches!(bytes[idx], b'e' | b'E') {
            idx += 1;
            if idx < bytes.len() && matches!(bytes[idx], b'+' | b'-') {
                idx += 1;
            }
            let exp_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            return idx > exp_start && idx == bytes.len();
        }
        false
    };
    let mut tokens: Vec<Tok<'_>> = Vec::with_capacity(raw_tokens.len());
    for (idx, rt) in raw_tokens.iter().copied().enumerate() {
        let prev_is_dot = tokens.last().is_some_and(|t| matches!(t.kind, TokKind::Dot));
        let prev_part_adjacent_or_comment = tokens.last().is_some_and(|t| {
            let is_non_kw_part = match t.kind {
                TokKind::ChainPart | TokKind::NumberPart | TokKind::EllipsisPart | TokKind::InvalidQuotedIdent => true,
                TokKind::Word(w) => {
                    t.end == rt.start
                        || !(CLAUSE_TERMINATORS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
                            || matches!(
                                w.to_ascii_uppercase().as_str(),
                                "FROM"
                                    | "JOIN"
                                    | "STRAIGHT_JOIN"
                                    | "INTO"
                                    | "UPDATE"
                                    | "TABLE"
                                    | "AS"
                                    | "ON"
                                    | "USING"
                                    | "AND"
                                    | "OR"
                                    | "NOT"
                                    | "IN"
                                    | "IS"
                                    | "CASE"
                                    | "WHEN"
                                    | "THEN"
                                    | "ELSE"
                                    | "BETWEEN"
                                    | "LIKE"
                                    | "ILIKE"
                                    | "BY"
                            ))
                }
                _ => false,
            };
            if !is_non_kw_part {
                return false;
            }
            t.end == rt.start || expr[t.end..rt.start].contains("/*") || expr[t.end..rt.start].contains("--")
        });
        let next_is_dot =
            raw_tokens.get(idx + 1).is_some_and(|t| matches!(t.kind, RawKind::Dot | RawKind::NumberLeadingDot));
        let next_adjacent_chain_or_star = raw_tokens.get(idx + 1).is_some_and(|t| {
            let chain_like = matches!(
                t.kind,
                RawKind::Word(_)
                    | RawKind::QuotedIdent
                    | RawKind::InvalidQuotedIdent
                    | RawKind::DoubleQuoted
                    | RawKind::NumberNoDot
                    | RawKind::NumberWithDot
                    | RawKind::NumberLeadingDot
                    | RawKind::NumberTrailingDot
                    | RawKind::QuestionPlaceholder
                    | RawKind::Ellipsis
                    | RawKind::Star
            );
            chain_like
                && (t.start == rt.end || expr[rt.end..t.start].contains("/*") || expr[rt.end..t.start].contains("--"))
        });
        match rt.kind {
            RawKind::Word(w) => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Word(w) }),
            RawKind::QuotedIdent | RawKind::DoubleQuoted => {
                tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::ChainPart });
            }
            RawKind::InvalidQuotedIdent => {
                tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::InvalidQuotedIdent });
            }
            RawKind::NumberNoDot => {
                tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::NumberPart });
            }
            RawKind::QuestionPlaceholder => {
                let kind = if prev_is_dot || next_is_dot { TokKind::ChainPart } else { TokKind::Other };
                tokens.push(Tok { start: rt.start, end: rt.end, kind });
            }
            RawKind::Ellipsis => {
                let kind = if prev_is_dot || next_is_dot { TokKind::EllipsisPart } else { TokKind::Other };
                tokens.push(Tok { start: rt.start, end: rt.end, kind });
            }
            RawKind::NumberLeadingDot => {
                let tail = &expr[rt.start + 1..rt.end];
                if prev_is_dot || prev_part_adjacent_or_comment || next_is_dot || !is_plain_decimal_tail(tail) {
                    tokens.push(Tok { start: rt.start, end: rt.start + 1, kind: TokKind::Dot });
                    if rt.start + 1 < rt.end {
                        tokens.push(Tok { start: rt.start + 1, end: rt.end, kind: TokKind::NumberPart });
                    }
                } else {
                    tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Other });
                }
            }
            RawKind::NumberTrailingDot => {
                if prev_is_dot || next_is_dot || next_adjacent_chain_or_star {
                    if rt.start < rt.end - 1 {
                        tokens.push(Tok { start: rt.start, end: rt.end - 1, kind: TokKind::NumberPart });
                    }
                    tokens.push(Tok { start: rt.end - 1, end: rt.end, kind: TokKind::Dot });
                } else {
                    tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Other });
                }
            }
            RawKind::NumberWithDot => {
                let slice = &expr[rt.start..rt.end];
                let dot_off = slice.find('.').unwrap_or(0);
                let after_dot_starts_ident =
                    slice.as_bytes().get(dot_off + 1).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
                if prev_is_dot || next_is_dot || after_dot_starts_ident {
                    tokens.push(Tok { start: rt.start, end: rt.start + dot_off, kind: TokKind::NumberPart });
                    tokens.push(Tok { start: rt.start + dot_off, end: rt.start + dot_off + 1, kind: TokKind::Dot });
                    let tail_kind = if after_dot_starts_ident { TokKind::ChainPart } else { TokKind::NumberPart };
                    tokens.push(Tok { start: rt.start + dot_off + 1, end: rt.end, kind: tail_kind });
                } else {
                    tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Other });
                }
            }
            RawKind::Dot => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Dot }),
            RawKind::DoubleColon => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::DoubleColon }),
            RawKind::LParen => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::LParen }),
            RawKind::RParen => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::RParen }),
            RawKind::Comma => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Comma }),
            RawKind::Star => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Star }),
            RawKind::Semicolon => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Semicolon }),
            RawKind::Other => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Other }),
            RawKind::Unclassifiable => tokens.push(Tok { start: rt.start, end: rt.end, kind: TokKind::Unclassifiable }),
        }
    }

    qualifier_edits(expr, &tokens, grammar, keep_parts, Position::Expression)
}

fn expression_contains_disallowed_colon(expr: &str, grammar: &GrammarProfile) -> bool {
    const PARAM_PRECEDING_KEYWORDS: &[&str] = &[
        "AND", "OR", "NOT", "IN", "IS", "LIKE", "ILIKE", "GLOB", "MATCH", "REGEXP", "BETWEEN", "CASE", "WHEN", "THEN",
        "ELSE", "LIMIT", "OFFSET", "BY", "ON", "WHERE", "HAVING", "SET",
    ];
    let allows_colon_param =
        grammar.fingerprint_named_parameters.contains(&b':') || grammar.redact_parameter_markers.contains(&":name");
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    for backslash in modes.into_iter().flatten() {
        let mode = SqlMode { backslash, double_quote };
        let mut disallowed = false;
        let mut last_non_ws_allows_param = true;
        let mut saw_semicolon = false;
        scan_spanned(expr, ScanOptions::for_redact_mode(grammar, mode), |start, end, span| {
            match span {
                RawSpan::Whitespace(_) | RawSpan::BlockComment { .. } | RawSpan::LineComment { .. } => {}
                RawSpan::Punct("::") => {
                    if saw_semicolon {
                        disallowed = true;
                        return false;
                    }
                    last_non_ws_allows_param = false;
                }
                RawSpan::Punct(p) if p.contains(':') => {
                    disallowed = true;
                    return false;
                }
                // Strict parameter scanning classifies an undeclared, glued or digit-led
                // colon marker as a masked number. Its raw colon still starts an untrusted
                // plan label and cannot be treated as an ordinary expression value.
                RawSpan::OpaqueText(raw) | RawSpan::Number(raw) => {
                    if raw.contains(':') {
                        disallowed = true;
                        return false;
                    }
                    last_non_ws_allows_param = false;
                }
                RawSpan::Marker(m) if m.starts_with(':') => {
                    let rest = &m.as_bytes()[1..];
                    let valid_ascii_ident = !rest.is_empty()
                        && (rest[0].is_ascii_alphabetic() || rest[0] == b'_')
                        && rest[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
                    let glued_to_prev = expr[..start]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '\'' | '"' | '`' | ']' | ')'));
                    let glued_to_next = expr[end..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '@' | '#' | '$' | '('));
                    if saw_semicolon
                        || !allows_colon_param
                        || !valid_ascii_ident
                        || glued_to_prev
                        || glued_to_next
                        || !last_non_ws_allows_param
                    {
                        disallowed = true;
                        return false;
                    }
                    last_non_ws_allows_param = false;
                }
                RawSpan::Semicolon => {
                    saw_semicolon = true;
                    last_non_ws_allows_param = false;
                }
                RawSpan::Punct(")" | "]" | ".") => {
                    last_non_ws_allows_param = false;
                }
                RawSpan::Punct(_) => {
                    last_non_ws_allows_param = true;
                }
                RawSpan::Word(w) => {
                    last_non_ws_allows_param = PARAM_PRECEDING_KEYWORDS.iter().any(|kw| w.eq_ignore_ascii_case(kw));
                }
                _ => {
                    last_non_ws_allows_param = false;
                }
            }
            true
        });
        if disallowed {
            return true;
        }
    }
    false
}

fn is_known_text_label(key: &str, vocab: &PlanVocab<'_>) -> bool {
    if vocab.text_labels.iter().any(|known| known.eq_ignore_ascii_case(key)) {
        return true;
    }
    // Tree-prefixed label such as `-> Filter`.
    if let Some(after_arrow) = key.strip_prefix("->")
        && vocab.text_labels.iter().any(|known| known.eq_ignore_ascii_case(after_arrow.trim()))
    {
        return true;
    }
    false
}

fn is_parallel_worker_label(key: &str, vocab: &PlanVocab<'_>) -> bool {
    vocab.text_syntax == codes::TEXT_SYNTAX_COSTED_TREE && key.strip_prefix("Worker ").is_some_and(is_unsigned_int)
}

fn split_tree_prefix(line: &str, allow_bar_prefixes: bool) -> (&str, &str) {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let mut pos = indent_len;
    loop {
        let s = &line[pos..];
        if let Some(rest) = s.strip_prefix("->") {
            let after_ws = rest.trim_start();
            pos = line.len() - after_ws.len();
        } else if allow_bar_prefixes && let Some(rest) = s.strip_prefix("|--").or_else(|| s.strip_prefix("`--")) {
            let after_ws = rest.trim_start();
            pos = line.len() - after_ws.len();
        } else if allow_bar_prefixes && let Some(rest) = s.strip_prefix('|') {
            let after_ws = rest.trim_start();
            pos = line.len() - after_ws.len();
        } else {
            break;
        }
    }
    (&line[..pos], &line[pos..])
}

fn match_longest_operator<'a>(text: &'a str, operators: &[&str]) -> Option<(&'a str, &'a str)> {
    let mut best_len = 0usize;
    for op in operators {
        if op.len() > best_len
            && let Some(rest) = strip_ascii_prefix(text, op)
            && (rest.is_empty() || rest.starts_with([' ', '(']))
        {
            best_len = op.len();
        }
    }
    (best_len > 0).then(|| (&text[..best_len], &text[best_len..]))
}

fn is_declared_synthetic_target(token: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|pattern| {
        if let Some((prefix, suffix)) = pattern.split_once('#') {
            token.strip_prefix(prefix).and_then(|rest| rest.strip_suffix(suffix)).is_some_and(|digits| {
                !digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit())
            })
        } else {
            token.eq_ignore_ascii_case(pattern)
        }
    })
}

fn redact_operator_line_with_figures(line: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    let rendered = if let Some(at) = find_trailing_figures(line, grammar, vocab.trailing_metric_keys) {
        let prefix = &line[..at];
        let trimmed_prefix = prefix.trim_end();
        let gap = &prefix[trimmed_prefix.len()..];
        let redacted = redact_operator_line(trimmed_prefix, grammar, vocab)?;
        format!("{redacted}{gap}{}", &line[at..])
    } else {
        redact_operator_line(line, grammar, vocab)?
    };
    if rendered.chars().any(|c| matches!(c, '\0' | '\x0b' | '\x0c' | '\u{0085}' | '\u{2028}' | '\u{2029}')) {
        return None;
    }
    Some(rendered)
}

/// Strictly parse and redact an EXPLAIN text operator line under the engine's declared closed
/// text-plan syntax, stripping leading server/database qualifiers and failing closed on any
/// unrecognized clause, endpoint, path, or arbitrary trailing text.
fn redact_operator_line(line: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    match vocab.text_syntax {
        codes::TEXT_SYNTAX_COSTED_TREE => redact_costed_tree_operator_line(line, grammar, vocab),
        codes::TEXT_SYNTAX_ARROW_TREE => redact_arrow_tree_operator_line(line, grammar, vocab),
        codes::TEXT_SYNTAX_BAR_TREE => redact_bar_tree_operator_line(line, grammar, vocab),
        codes::TEXT_SYNTAX_PARENTHESIZED => redact_parenthesized_operator_line(line, grammar, vocab),
        _ => None,
    }
}

fn redact_costed_tree_operator_line(line: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    let (prefix, body) = split_tree_prefix(line, false);
    let body = body.trim_end();
    if body.is_empty() {
        return None;
    }
    // Tree-prefixed expression labels (e.g. `-> Filter: (o.note = 'x')` in portable default mode).
    if prefix.contains("->")
        && let Some((key, value)) = body.split_once(": ")
        && vocab.text_labels.iter().any(|known| known.eq_ignore_ascii_case(key.trim()))
    {
        let redacted = redact_text_plan_expression(value, grammar, vocab)?;
        return Some(format!("{prefix}{key}: {redacted}"));
    }
    // Canonical SubPlan / InitPlan / CTE headers only.
    if body.starts_with("SubPlan ") || body.starts_with("InitPlan ") || body.starts_with("CTE ") {
        return is_valid_subplan_name(body, grammar).then(|| format!("{prefix}{body}"));
    }

    let mut out = String::with_capacity(line.len());
    out.push_str(prefix);
    let mut rest = body;
    for modifier in ["Parallel ", "Async ", "Partial ", "Finalize "] {
        if let Some(after) = strip_ascii_prefix(rest, modifier) {
            out.push_str(&rest[..modifier.len()]);
            rest = after.trim_start();
        }
    }

    // Match operator name (DML `Insert/Update/Delete/Merge`, typed joins, SetOp, Custom Scan, or declared operator).
    let (op_text, after_op) = match_costed_tree_operator(rest, vocab)?;
    out.push_str(op_text);
    rest = after_op.trim_start();

    if let Some(after) = strip_ascii_prefix(rest, "Backward")
        && (after.is_empty() || after.starts_with(' '))
    {
        out.push_str(" Backward");
        rest = after.trim_start();
    }

    if let Some(after) = strip_ascii_prefix(rest, "using ") {
        let (idx, tail) = take_scanner_identifier_prefix(after.trim_start(), grammar, 4, vocab.ident_keep_parts)?;
        out.push_str(" using ");
        out.push_str(&idx);
        rest = tail.trim_start();
    }

    if let Some(after) = strip_ascii_prefix(rest, "on ") {
        let (rel, tail) = take_scanner_identifier_prefix(after.trim_start(), grammar, 4, vocab.ident_keep_parts)?;
        out.push_str(" on ");
        out.push_str(&rel);
        rest = tail.trim_start();
        if !rest.is_empty() {
            let (alias, alias_tail) = take_scanner_identifier_prefix(rest, grammar, 1, 1)?;
            out.push(' ');
            out.push_str(&alias);
            rest = alias_tail.trim_start();
        }
    }

    rest.is_empty().then_some(out)
}

fn match_costed_tree_operator<'a>(text: &'a str, vocab: &PlanVocab<'_>) -> Option<(&'a str, &'a str)> {
    for dml in ["Insert", "Update", "Delete", "Merge"] {
        if let Some(after) = strip_ascii_prefix(text, dml)
            && strip_ascii_prefix(after, " on ").is_some()
        {
            return Some((&text[..dml.len()], after));
        }
    }
    for set_op in [
        "HashSetOp Intersect All",
        "HashSetOp Intersect",
        "HashSetOp Except All",
        "HashSetOp Except",
        "SetOp Intersect All",
        "SetOp Intersect",
        "SetOp Except All",
        "SetOp Except",
    ] {
        if let Some(after) = strip_ascii_prefix(text, set_op)
            && (after.is_empty() || after.starts_with(' '))
        {
            return Some((&text[..set_op.len()], after));
        }
    }
    for join_head in ["Nested Loop", "Hash", "Merge"] {
        if let Some(after_head) = strip_ascii_prefix(text, join_head) {
            for join_kind in [
                " Right Semi Join",
                " Right Anti Join",
                " Left Join",
                " Right Join",
                " Full Join",
                " Semi Join",
                " Anti Join",
                " Inner Join",
                " Join",
                " Right Semi",
                " Right Anti",
                " Left",
                " Right",
                " Full",
                " Semi",
                " Anti",
            ] {
                if join_head != "Nested Loop" && !join_kind.ends_with(" Join") {
                    continue;
                }
                if let Some(after) = strip_ascii_prefix(after_head, join_kind)
                    && (after.is_empty() || after.starts_with(' '))
                {
                    let len = join_head.len() + join_kind.len();
                    return Some((&text[..len], after));
                }
            }
        }
    }
    if let Some(after_custom) = strip_ascii_prefix(text, "Custom Scan")
        && let Some(after_lparen) = after_custom.strip_prefix(" (")
        && let Some(close) = after_lparen.find(')')
    {
        let provider = &after_lparen[..close];
        let allowed = vocab
            .json_enums
            .iter()
            .find(|(k, _)| *k == "Custom Plan Provider")
            .is_some_and(|(_, vals)| vals.iter().any(|v| v.eq_ignore_ascii_case(provider)));
        if allowed {
            let len = "Custom Scan (".len() + close + 1;
            let tail = &text[len..];
            if tail.is_empty() || tail.starts_with(' ') {
                return Some((&text[..len], tail));
            }
        }
    }
    match_longest_operator(text, vocab.operators)
}

fn redact_arrow_tree_operator_line(line: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    let (prefix, body) = split_tree_prefix(line, false);
    let body = body.trim_end();
    if body.is_empty() {
        return None;
    }
    // Labelled EXPLAIN TREE lines: `-> Filter: (o.customer_id = 7)`, `-> Sort: o.total DESC`, `-> Limit: 10 row(s)`.
    if let Some((key, value)) = body.split_once(": ") {
        if vocab.text_labels.iter().any(|known| known.eq_ignore_ascii_case(key.trim())) {
            let redacted = redact_text_plan_expression(value, grammar, vocab)?;
            return Some(format!("{prefix}{key}: {redacted}"));
        }
        return None;
    }

    let (op_text, after_op) = match_longest_operator(body, vocab.operators)?;
    let mut out = String::with_capacity(line.len());
    out.push_str(prefix);
    out.push_str(op_text);
    let mut rest = after_op.trim_start();

    if let Some(after) = strip_ascii_prefix(rest, "on ") {
        let target_text = after.trim_start();
        if let Some(close) = target_text.starts_with('<').then(|| target_text.find('>')).flatten() {
            let tag = &target_text[..=close];
            if !is_declared_synthetic_target(tag, vocab.synthetic_targets) {
                return None;
            }
            out.push_str(" on ");
            out.push_str(tag);
            rest = target_text[close + 1..].trim_start();
        } else {
            let (rel, tail) = take_scanner_identifier_prefix(target_text, grammar, 4, vocab.ident_keep_parts)?;
            out.push_str(" on ");
            out.push_str(&rel);
            rest = tail.trim_start();
        }
    }

    if let Some(after) = strip_ascii_prefix(rest, "using ") {
        let (idx, tail) = take_scanner_identifier_prefix(after.trim_start(), grammar, 2, vocab.ident_keep_parts)?;
        out.push_str(" using ");
        out.push_str(&idx);
        rest = tail.trim_start();
    }

    if rest.is_empty() {
        return Some(out);
    }
    let expression = if let Some(after) = strip_ascii_prefix(rest, "over ") {
        out.push_str(" over");
        after.trim_start()
    } else {
        rest
    };
    let (expr, tail) = take_balanced_parens(expression, grammar)?;
    out.push(' ');
    out.push_str(&redact_text_plan_expression(expr, grammar, vocab)?);
    let tail = tail.trim();
    if !tail.is_empty() {
        let description = tail.strip_prefix('(')?.strip_suffix(')')?;
        if !vocab.safe_descriptions.contains(&description) {
            return None;
        }
        out.push(' ');
        out.push_str(tail);
    }
    Some(out)
}

/// A clause cut can consume the closing parenthesis. Keep the enclosing operator and
/// replace its whole predicate in that case, so the public tree is still valid on replay.
fn redact_tree_predicate(expr: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    let public = redact_text_plan_expression(expr, grammar, vocab)?;
    if take_balanced_parens(&public, grammar).is_some_and(|(_, tail)| tail.is_empty()) {
        Some(public)
    } else {
        Some("(…)".to_owned())
    }
}

fn redact_bar_tree_operator_line(line: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    let (prefix, body) = split_tree_prefix(line, true);
    let body = body.trim_end();
    if body.is_empty() {
        return None;
    }
    if body.eq_ignore_ascii_case("QUERY PLAN") {
        return Some(format!("{prefix}{body}"));
    }
    if let Some(after) = strip_ascii_prefix(body, "USE TEMP B-TREE") {
        const PURPOSES: &[&str] = &[" FOR ORDER BY", " FOR GROUP BY", " FOR DISTINCT", " FOR RIGHT PART OF ORDER BY"];
        return PURPOSES.iter().any(|p| after.eq_ignore_ascii_case(p)).then(|| format!("{prefix}{body}"));
    }
    if let Some(after) = strip_ascii_prefix(body, "BLOOM FILTER ON ") {
        let (rel, tail) = take_scanner_identifier_prefix(after.trim_start(), grammar, 3, vocab.ident_keep_parts)?;
        let (expr, rem) = take_balanced_parens(tail.trim_start(), grammar)?;
        if !rem.trim().is_empty() {
            return None;
        }
        let redacted = redact_tree_predicate(expr, grammar, vocab)?;
        return Some(format!("{prefix}BLOOM FILTER ON {rel} {redacted}"));
    }
    for auto_prefix in ["AUTOMATIC COVERING INDEX ON ", "AUTOMATIC INDEX ON "] {
        if let Some(after) = strip_ascii_prefix(body, auto_prefix) {
            let (rel, tail) = take_scanner_identifier_prefix(after.trim_start(), grammar, 3, vocab.ident_keep_parts)?;
            let (expr, rem) = take_balanced_parens(tail.trim_start(), grammar)?;
            if !rem.trim().is_empty() {
                return None;
            }
            let redacted = redact_tree_predicate(expr, grammar, vocab)?;
            return Some(format!("{prefix}{auto_prefix}{rel}{redacted}"));
        }
    }
    for named_op in ["CO-ROUTINE ", "MATERIALIZE "] {
        if let Some(after) = strip_ascii_prefix(body, named_op) {
            let clean = sanitize_scanner_identifier_keep(after.trim(), grammar, 1, 1, false)?;
            return Some(format!("{prefix}{named_op}{clean}"));
        }
    }
    if let Some(after) = strip_ascii_prefix(body, "SCALAR SUBQUERY ") {
        return is_unsigned_int(after.trim()).then(|| format!("{prefix}SCALAR SUBQUERY {}", after.trim()));
    }
    for fixed_op in [
        "LIST SUBQUERIES",
        "COMPOUND SUBQUERIES",
        "MERGE",
        "MULTI-INDEX OR",
        "UNION ALL",
        "UNION",
        "INTERSECT",
        "EXCEPT",
    ] {
        if let Some(after) = strip_ascii_prefix(body, fixed_op) {
            let tail = after.trim();
            if tail.is_empty()
                || tail.eq_ignore_ascii_case("(LEFT-MOST SUBQUERY)")
                || tail.eq_ignore_ascii_case("(RIGHT-MOST SUBQUERY)")
            {
                return Some(format!("{prefix}{body}"));
            }
        }
    }

    // `SCAN` / `SEARCH` [TABLE] <relation> [AS <alias>] [VIRTUAL TABLE INDEX ... | USING ...] [LEFT-JOIN|RIGHT-JOIN]
    let op_word = if strip_ascii_prefix(body, "SCAN ").is_some() {
        &body[..4]
    } else if strip_ascii_prefix(body, "SEARCH ").is_some() {
        &body[..6]
    } else {
        return None;
    };
    let mut out = String::with_capacity(line.len());
    out.push_str(prefix);
    out.push_str(op_word);
    let mut rest = body[op_word.len()..].trim_start();
    if let Some(after) = strip_ascii_prefix(rest, "TABLE ") {
        out.push_str(" TABLE");
        rest = after.trim_start();
    }
    let (rel, tail) = take_scanner_identifier_prefix(rest, grammar, 3, vocab.ident_keep_parts)?;
    out.push(' ');
    out.push_str(&rel);
    rest = tail.trim_start();

    if let Some(after) = strip_ascii_prefix(rest, "AS ") {
        let (alias, alias_tail) = take_scanner_identifier_prefix(after.trim_start(), grammar, 1, 1)?;
        out.push_str(" AS ");
        out.push_str(&alias);
        rest = alias_tail.trim_start();
    }

    if let Some(after) = strip_ascii_prefix(rest, "VIRTUAL TABLE INDEX")
        && (after.is_empty() || after.starts_with([' ', ':']))
    {
        out.push_str(" VIRTUAL TABLE INDEX …");
        return Some(out);
    }

    if let Some(after_using) = strip_ascii_prefix(rest, "USING ") {
        rest = after_using.trim_start();
        let mut matched_using = false;
        for idx_kw in ["COVERING INDEX ", "INDEX "] {
            if let Some(after_kw) = strip_ascii_prefix(rest, idx_kw) {
                let (idx, idx_tail) = take_scanner_identifier_prefix(after_kw.trim_start(), grammar, 2, 1)?;
                out.push_str(" USING ");
                out.push_str(idx_kw.trim_end());
                out.push(' ');
                out.push_str(&idx);
                rest = idx_tail.trim_start();
                matched_using = true;
                break;
            }
        }
        if !matched_using {
            for fixed_kw in ["AUTOMATIC COVERING INDEX", "AUTOMATIC INDEX", "INTEGER PRIMARY KEY", "PRIMARY KEY"] {
                if let Some(after_kw) = strip_ascii_prefix(rest, fixed_kw)
                    && (after_kw.is_empty() || after_kw.starts_with([' ', '(']))
                {
                    out.push_str(" USING ");
                    out.push_str(fixed_kw);
                    rest = after_kw.trim_start();
                    matched_using = true;
                    break;
                }
            }
        }
        if !matched_using {
            return None;
        }
        if rest.starts_with('(') {
            let (expr, expr_tail) = take_balanced_parens(rest, grammar)?;
            let redacted = redact_tree_predicate(expr, grammar, vocab)?;
            out.push(' ');
            out.push_str(&redacted);
            rest = expr_tail.trim_start();
        }
    }

    for join_flag in ["LEFT-JOIN", "RIGHT-JOIN"] {
        if let Some(after_flag) = strip_ascii_prefix(rest, join_flag)
            && after_flag.trim().is_empty()
        {
            out.push(' ');
            out.push_str(join_flag);
            rest = "";
            break;
        }
    }

    rest.is_empty().then_some(out)
}

fn redact_parenthesized_operator_line(line: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    let body = line.trim_start();
    let indent = &line[..line.len() - body.len()];
    let body = body.trim_end();
    let (op_text, after_op) = match_longest_operator(body, vocab.operators)?;
    let rest = after_op.trim_start();
    if rest.is_empty() {
        return Some(format!("{indent}{op_text}"));
    }
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    let public = operator_description(op_text, inner, grammar, vocab).unwrap_or_else(|| "…".into());
    Some(format!("{indent}{op_text} ({public})"))
}

/// Return the native operator's description projection when the plan profile declares it.
/// Other profiles store SQL text in detail slots and use their normal expression rules.
pub fn redact_operator_description(
    op: &str,
    text: &str,
    grammar: &GrammarProfile,
    profile: &PlanProfile,
) -> Option<String> {
    if !profile.plan_json_keys.iter().any(|(_, role)| *role == codes::JSON_DESCRIPTION) {
        return None;
    }
    Some(operator_description(op, text, grammar, &PlanVocab::from_profile(profile)).unwrap_or_else(|| "…".into()))
}

fn operator_description(op: &str, text: &str, grammar: &GrammarProfile, vocab: &PlanVocab<'_>) -> Option<String> {
    if !vocab.operators.iter().any(|known| known.eq_ignore_ascii_case(op))
        || vocab.sensitive_operators.iter().any(|sensitive| sensitive.eq_ignore_ascii_case(op))
    {
        return None;
    }
    if vocab.table_operators.iter().any(|table| table.eq_ignore_ascii_case(op)) {
        return sanitize_scanner_identifier_keep(text.trim(), grammar, 3, vocab.ident_keep_parts, false);
    }
    vocab.safe_descriptions.iter().any(|desc| desc.eq_ignore_ascii_case(text.trim())).then(|| text.trim().to_owned())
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
    redact_single_text_line_depth(line, grammar, vocab, in_known_label, 0)
}

fn redact_single_text_line_depth(
    line: &str,
    grammar: &GrammarProfile,
    vocab: &PlanVocab<'_>,
    in_known_label: bool,
    worker_depth: usize,
) -> (String, bool) {
    let body = line.trim_start();
    if body.is_empty() {
        return (line.to_owned(), false);
    }
    let indent = &line[..line.len() - body.len()];

    if let Some(at) = find_trailing_figures(line, grammar, vocab.trailing_metric_keys) {
        let prefix = &line[..at];
        let trimmed_prefix = prefix.trim_end();
        let gap = &prefix[trimmed_prefix.len()..];
        if let Some(redacted_prefix) = redact_operator_line(trimmed_prefix, grammar, vocab) {
            return (format!("{redacted_prefix}{gap}{}", &line[at..]), false);
        }
        return (format!("{indent}…"), false);
    }

    if let Some((key, value)) = body.split_once(": ") {
        let trimmed_key = key.trim();
        if worker_depth == 0 && is_parallel_worker_label(trimmed_key, vocab) {
            let trimmed_val = value.trim_start();
            let extra_gap = &value[..value.len() - trimmed_val.len()];
            if is_bare_worker_figures(trimmed_val, vocab.trailing_metric_keys) {
                return (line.to_owned(), false);
            }
            let (inner, opens) = redact_single_text_line_depth(trimmed_val, grammar, vocab, false, worker_depth + 1);
            return (format!("{indent}{key}: {extra_gap}{inner}"), opens);
        }
        if let Some((_, code)) = vocab.text_measures.iter().find(|(m, _)| m.eq_ignore_ascii_case(trimmed_key)) {
            if matches_measure_grammar(value, *code) {
                return (line.to_owned(), false);
            }
            return (format!("{indent}{key}: …"), false);
        }
        if is_object_text_label(trimmed_key, vocab) {
            return match redact_object_label_list(value, grammar, vocab.ident_keep_parts) {
                Some(redacted) => (format!("{indent}{key}: {redacted}"), false),
                None => (format!("{indent}…"), false),
            };
        }
        if is_known_text_label(trimmed_key, vocab) {
            return match redact_text_plan_expression(value, grammar, vocab) {
                Some(redacted) => (format!("{indent}{key}: {redacted}"), true),
                None => (format!("{indent}…"), false),
            };
        }
        // Fail closed on any unrecognized `Key: value` line (never keep arbitrary keys verbatim).
        return (format!("{indent}…"), false);
    }

    if let Some(header) = body.strip_suffix(':') {
        let trimmed_header = header.trim();
        if vocab.text_measures.iter().any(|(m, _)| m.eq_ignore_ascii_case(trimmed_header))
            || is_object_text_label(trimmed_header, vocab)
            || is_known_text_label(trimmed_header, vocab)
            || (worker_depth == 0 && is_parallel_worker_label(trimmed_header, vocab))
        {
            return (line.to_owned(), false);
        }
        return (format!("{indent}…"), false);
    }

    if let Some(rendered) = redact_operator_line(line, grammar, vocab) {
        return (rendered, false);
    }

    // Wrapped SQL predicate continuation immediately below a validated expression label
    // (for example `  AND (col = 1)` below `  Filter: ...`).
    if in_known_label && is_sql_continuation_start(body) {
        return match redact_text_plan_expression(body, grammar, vocab) {
            Some(redacted) => (format!("{indent}{redacted}"), true),
            None => (format!("{indent}…"), false),
        };
    }

    (format!("{indent}…"), false)
}

fn is_sql_continuation_start(body: &str) -> bool {
    if body.starts_with(['(', ')']) {
        return true;
    }
    if ["AND ", "OR ", "NOT ", "WHEN ", "THEN ", "ELSE "].iter().any(|kw| strip_ascii_prefix(body, kw).is_some()) {
        return true;
    }
    strip_ascii_prefix(body, "END").is_some_and(|rest| {
        rest.is_empty() || !rest.as_bytes()[0].is_ascii_alphanumeric() && rest.as_bytes()[0] != b'_'
    })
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

fn is_bare_worker_figures(val: &str, metric_keys: &[&str]) -> bool {
    let trimmed = val.trim_end_matches(' ');
    if trimmed == "(never executed)" {
        return true;
    }
    trimmed.starts_with("actual ") && is_trailing_figure_group_inner(trimmed, metric_keys)
}

fn is_trailing_figure_group_inner(inner: &str, metric_keys: &[&str]) -> bool {
    if inner.contains(['(', ')', '\t', '\r', '\n']) {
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
    saw_pair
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
            if !is_trailing_figure_group_inner(&rest[1..close], metric_keys) {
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
    is_decimal_with_unit(v, SIZE_UNITS)
}

fn is_decimal_with_unit(v: &str, units: &[&str]) -> bool {
    if is_plain_decimal(v) {
        return true;
    }
    let unit_at = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(unit_at);
    let rest = unit.trim_start_matches(' ');
    is_plain_decimal(number) && unit.len() - rest.len() <= 1 && units.contains(&rest)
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
