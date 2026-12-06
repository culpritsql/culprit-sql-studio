//! Redaction of portable JSON and text plan formats.

use crate::{
    GrammarProfile,
    dialect::SqlMode,
    sql::{
        redact_sql_for_grammar,
        scanner::{RawSpan, ScanOptions, scan_spanned},
    },
};

/// Units a plan writes after a measured number: sizes ("106M", "1G", "8kB", "4MB"),
/// times ("0.5ms") and shares ("10%").
const MEASUREMENT_UNITS: &[&str] = &[
    "K", "M", "G", "T", "P", "E", "B", "KB", "kB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "TiB", "ms", "us", "s", "%",
];

/// A value that is a measurement (cost, rows, a size, a flag), not text that could hold data. A whole value that is a
/// number with a unit is the plan's own figure: a literal from the statement is never only that.
pub fn is_measurement(value: &str) -> bool {
    let v = value.trim();
    let unit_at = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(unit_at);
    v.parse::<f64>().is_ok()
        || (number.parse::<f64>().is_ok() && MEASUREMENT_UNITS.contains(&unit.trim_start()))
        || matches!(v.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no")
}

/// Mask literal text in a valid JSON plan, retaining measurements and structure.
pub fn redact_json_plan(raw: &str, grammar: &GrammarProfile) -> Option<String> {
    if raw.len() > super::MAX_PLAN_BYTES {
        return None;
    }
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with(['{', '[']) {
        return None;
    }
    let mut value = serde_json::from_str(trimmed).ok()?;
    redact_json(&mut value, grammar);
    serde_json::to_string_pretty(&value).ok()
}

/// Redact an EXPLAIN text plan while retaining its reported measurements.
pub fn redact_text_plan(raw: &str, grammar: &GrammarProfile) -> String {
    if raw.len() > super::MAX_PLAN_BYTES {
        return "…".into();
    }
    raw.lines().map(|line| redact_text_line(line, grammar)).collect::<Vec<_>>().join("\n")
}

fn redact_json(value: &mut serde_json::Value, grammar: &GrammarProfile) {
    match value {
        serde_json::Value::String(s) if !is_measurement(s) => *s = redact_sql_for_grammar(s, grammar),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| redact_json(v, grammar)),
        serde_json::Value::Object(map) => map.values_mut().for_each(|v| redact_json(v, grammar)),
        _ => {}
    }
}

fn find_trailing_figures(line: &str, grammar: &GrammarProfile) -> Option<usize> {
    let double_quote = crate::sql::redact::double_quote_for(grammar, false);
    let modes = crate::sql::redact::redact_backslash_modes(grammar);
    let first = find_trailing_figures_in_mode(line, grammar, SqlMode { backslash: modes[0]?, double_quote })?;
    if let Some(alt_backslash) = modes[1] {
        let second = find_trailing_figures_in_mode(line, grammar, SqlMode { backslash: alt_backslash, double_quote })?;
        if first != second {
            return None;
        }
    }
    Some(first)
}

fn find_trailing_figures_in_mode(line: &str, grammar: &GrammarProfile, mode: SqlMode) -> Option<usize> {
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
                if paren_depth == 0 && candidate.is_none() && is_trailing_plan_figures(&line[start..]) {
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

fn is_trailing_plan_figures(tail: &str) -> bool {
    let mut rest = tail.trim_end();
    if rest.is_empty() {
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
            if inner.contains('(') || inner.contains("--") || inner.contains("/*") {
                return false;
            }
            let mut tokens = inner.split_whitespace().peekable();
            if tokens.peek() == Some(&"actual") {
                tokens.next();
            }
            let mut saw_pair = false;
            for token in tokens {
                let Some((key, value)) = token.split_once('=') else {
                    return false;
                };
                if key.is_empty()
                    || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    || !value.bytes().next().is_some_and(|b| b.is_ascii_digit() || b == b'-')
                    || !value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
                {
                    return false;
                }
                saw_pair = true;
            }
            if !saw_pair {
                return false;
            }
        }
        rest = rest[close + 1..].trim_start();
    }
    true
}

fn is_safe_measure_value(value: &str) -> bool {
    value.is_ascii() && !value.contains(['\'', '"', '$', '`', ';']) && !value.contains("--") && !value.contains("/*")
}

/// Text EXPLAIN and tree output: what comes before validated trailing `(cost=…)`/`(actual …)` figures,
/// and `Key: value` detail lines, may hold literals; validated figures and measurements stay.
fn redact_text_line(line: &str, grammar: &GrammarProfile) -> String {
    if let Some(at) = find_trailing_figures(line, grammar) {
        return format!("{}{}", redact_sql_for_grammar(&line[..at], grammar), &line[at..]);
    }
    let body = line.trim_start();
    if let Some((key, value)) = body.split_once(": ")
        && !key.is_empty()
        && key.chars().all(|c| c.is_alphanumeric() || c == ' ' || c == '-' || c == '/')
    {
        const MEASURES: &[&str] = &[
            "Buffers",
            "Planning",
            "Planning Time",
            "Execution Time",
            "Workers Planned",
            "Workers Launched",
            "Sort Method",
            "Heap Blocks",
            "Batches",
            "Memory Usage",
            "I/O Timings",
            "JIT",
            "Functions",
            "Options",
            "Timing",
            "Rows Removed by Filter",
            "Rows Removed by Index Recheck",
            "Rows Removed by Join Filter",
            "Heap Fetches",
            "Peak Memory Usage",
            "Disk Usage",
            "Cache Hits",
            "Cache Misses",
            "Cache Evictions",
            "Hits",
            "Misses",
            "Evictions",
        ];
        if MEASURES.iter().any(|m| m.eq_ignore_ascii_case(key.trim())) && is_safe_measure_value(value) {
            return line.to_string();
        }
        let indent = &line[..line.len() - body.len()];
        return format!("{indent}{key}: {}", redact_sql_for_grammar(value, grammar));
    }
    redact_sql_for_grammar(line, grammar)
}
