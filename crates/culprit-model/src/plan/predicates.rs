//! Column candidates in normalized plan predicates. The owning rule decides
//! whether the expression is indexable and how many columns to present.

use crate::dialect::lexical::{identifier_parts, skip_quoted_bytes};
use crate::sql::split_top_level_and;

const NOT_COLUMNS: &[&str] = &[
    "and",
    "or",
    "not",
    "is",
    "null",
    "true",
    "false",
    "like",
    "in",
    "any",
    "all",
    "between",
    "as",
    "text",
    "date",
    "integer",
    "bigint",
    "numeric",
    "timestamp",
    "timestamptz",
    "varchar",
    "nvarchar",
    "char",
    "bpchar",
    "interval",
    "subplan",
    "hashed",
    "exists",
    "case",
    "when",
    "then",
    "else",
    "end",
    "col1",
    "double",
    "decimal",
    "int",
    "cast",
    "convert_implicit",
    "convert",
    "scalar_operator",
    "getdate",
    "now",
    "current_date",
    "current_timestamp",
    "day",
    "month",
    "year",
    "hour",
    "minute",
    "second",
    "week",
    "quarter",
    "escape",
    "collate",
    // Type names a CONVERT or CAST writes beside its operand.
    "datetime",
    "datetime2",
    "datetimeoffset",
    "smalldatetime",
    "time",
    "money",
    "smallmoney",
    "float",
    "real",
    "bit",
    "smallint",
    "tinyint",
    "uniqueidentifier",
    "binary",
    "varbinary",
    "nchar",
    "ntext",
    "xml",
    "signed",
    "unsigned",
    "json",
    "jsonb",
    "boolean",
    "bool",
    "uuid",
    "bytea",
    "character",
    "varying",
    "precision",
    "const",
];

/// The leaf of each qualified name, preserving spelling and first occurrence.
/// Delimited parts may contain escaped delimiters, dots or conjunctions.
pub fn identifiers(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut columns = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'\'' {
            at = skip_quoted_bytes(bytes, at, byte, false);
        } else if byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'[' | b'"' | b'`') {
            let start = at;
            at = name_end(bytes, start);
            if let Some(column) = column_name(text, start, at) {
                push_unique(&mut columns, column);
            }
        } else {
            at += 1;
        }
    }
    columns
}

fn name_end(bytes: &[u8], mut at: usize) -> usize {
    while let Some(&first) = bytes.get(at) {
        match first {
            b'[' => at = skip_quoted_bytes(bytes, at, b']', false),
            b'"' | b'`' => at = skip_quoted_bytes(bytes, at, first, false),
            _ if name_byte(first) => {
                while bytes.get(at).is_some_and(|byte| name_byte(*byte)) {
                    at += 1;
                }
            }
            _ => break,
        }
        if bytes.get(at) != Some(&b'.') || bytes.get(at + 1).is_none_or(|next| *next == b' ') {
            break;
        }
        at += 1;
    }
    at
}

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'#')
}

fn column_name(text: &str, start: usize, end: usize) -> Option<String> {
    let token = &text[start..end];
    let following = &text[end..];
    let is_type = text[..start].trim_end().ends_with(':');
    let is_function = following.trim_start().starts_with('(') && !token.starts_with(['[', '`']);
    if is_type || is_function || following.starts_with('\'') {
        return None;
    }
    let leaf = identifier_parts(token)?.pop()?;
    (!leaf.starts_with(['@', '$'])
        && !NOT_COLUMNS.contains(&leaf.to_ascii_lowercase().as_str())
        && !leaf.chars().all(|c| c.is_ascii_digit()))
    .then_some(leaf)
}

fn push_unique(columns: &mut Vec<String>, name: String) {
    if !columns.iter().any(|column| column.eq_ignore_ascii_case(&name)) {
        columns.push(name);
    }
}

/// First column of each top-level conjunct, preferring equality over ranges.
/// Native rules which need every possible candidate can inspect the complete list.
pub fn ordered_filter_columns(text: &str) -> Vec<String> {
    let mut equality = Vec::new();
    let mut other = Vec::new();
    for part in split_top_level_and(text) {
        let Some(column) = identifiers(part).into_iter().next() else { continue };
        let lower = part.to_ascii_lowercase();
        let is_eq = lower.contains('=') && !lower.contains(">=") && !lower.contains("<=") && !lower.contains("<>")
            || lower.contains(" in (");
        push_unique(if is_eq { &mut equality } else { &mut other }, column);
    }
    for column in other {
        push_unique(&mut equality, column);
    }
    equality
}

/// A short key suggestion for a filtered scan.
pub fn filter_columns(text: &str) -> Vec<String> {
    const MAX_KEY_COLUMNS: usize = 4;
    let mut columns = ordered_filter_columns(text);
    columns.truncate(MAX_KEY_COLUMNS);
    columns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_delimiters_and_dots_do_not_split_a_column() {
        for (predicate, column) in [
            ("[t].[a]].b] = N'it''s AND quoted'", "a].b"),
            ("`t`.`a``.b` = ?", "a`.b"),
            (r#""t"."a"".b" = $1"#, "a\".b"),
        ] {
            assert_eq!(identifiers(predicate), [column]);
            assert_eq!(filter_columns(predicate), [column]);
        }
        assert!(identifiers("[t].[unfinished").is_empty());
    }

    #[test]
    fn native_matching_keeps_all_candidates_and_suggestions_are_bounded() {
        let predicate = "last_col > 0 AND k1 = 1 AND k2 IN (1,2) AND k3 = 3 AND k4 = 4 AND K1 > 0";
        assert_eq!(ordered_filter_columns(predicate), ["k1", "k2", "k3", "k4", "last_col"]);
        assert_eq!(filter_columns(predicate), ["k1", "k2", "k3", "k4"]);
    }
}
