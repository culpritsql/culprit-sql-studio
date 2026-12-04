//! Redaction of portable JSON and text plan formats.

use crate::{
    GrammarProfile,
    sql::{redact_sql_for_grammar, redact_strings_for_grammar},
};

/// Units a plan writes after a measured number: MySQL's `data_read_per_join` ("106M", "1G"), sizes ("8kB", "4MB"),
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

/// Postgres text EXPLAIN and MySQL tree output: what comes before the `(cost=…)`/`(actual …)` figures, and `Key: value`
/// detail lines, may hold literals; the figures are measurements and stay.
fn redact_text_line(line: &str, grammar: &GrammarProfile) -> String {
    let figures = ["(cost=", "(actual ", "(never executed)", "(rows="].iter().filter_map(|m| line.find(m)).min();
    if let Some(at) = figures {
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
        if MEASURES.iter().any(|m| m.eq_ignore_ascii_case(key.trim())) {
            return line.to_string();
        }
        let indent = &line[..line.len() - body.len()];
        return format!("{indent}{key}: {}", redact_sql_for_grammar(value, grammar));
    }
    redact_strings_for_grammar(line, grammar)
}
