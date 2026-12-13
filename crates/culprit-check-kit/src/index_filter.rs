//! Exact, deliberately limited static-predicate matching shared by checks and privacy-preserving evidence.
//! Unsupported expressions remain unknown; this is not an engine's general SQL predicate evaluator.

use culprit_model::GrammarProfile;
use culprit_model::dialect::{identifier_parts, quoted_end, skip_quoted_bytes};
use culprit_model::sql::{split_top_level_and, strip_outer_parens};

mod statement;
use statement::every_reading;

/// Column/literal equalities only. Unsupported predicates remain unknown.
pub fn filter_equalities(filter: &str) -> Option<Vec<(String, String)>> {
    let clauses = split_top_level_and(filter);
    if clauses.is_empty() {
        return None;
    }
    clauses
        .into_iter()
        .map(|clause| {
            let (lhs, rhs) = split_top_level_eq(clause)?;
            let column = column_operand(lhs)?;
            let literal = strip_outer_parens(rhs);
            is_literal(literal).then(|| (column, literal.to_string()))
        })
        .collect::<Option<Vec<_>>>()
        .filter(|c| !c.is_empty())
}

fn split_top_level_eq(clause: &str) -> Option<(&str, &str)> {
    let clause = strip_outer_parens(clause);
    let bytes = clause.as_bytes();
    let mut depth = 0i32;
    let mut eq_at = None;
    let mut i = 0;
    while i < bytes.len() {
        let close = match bytes[i] {
            b'\'' => Some(b'\''),
            b'"' => Some(b'"'),
            b'`' => Some(b'`'),
            b'[' => Some(b']'),
            _ => None,
        };
        if let Some(close) = close {
            i = skip_quoted_bytes(bytes, i, close, false);
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            b'<' | b'>' | b'!' if depth == 0 => return None,
            b'=' if depth == 0 => {
                if bytes.get(i + 1) == Some(&b'=') || eq_at.is_some() {
                    return None;
                }
                eq_at = Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    eq_at.map(|at| (&clause[..at], &clause[at + 1..]))
}

fn column_operand(raw: &str) -> Option<String> {
    let raw = strip_outer_parens(raw);
    if is_literal(raw) {
        return None;
    }
    let parts = identifier_parts(raw)?;
    let valid_part = |part: &str| {
        !part.is_empty()
            && !is_literal(part)
            && part.chars().all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '#' | '$'))
    };
    if !parts.iter().all(|p| valid_part(p)) {
        return None;
    }
    parts.into_iter().last()
}

pub fn is_literal(word: &str) -> bool {
    let word = word.trim();
    if word.parse::<f64>().is_ok() && !word.chars().any(char::is_whitespace) {
        return true;
    }
    let quoted = word.strip_prefix(['n', 'N']).filter(|rest| rest.starts_with('\'')).unwrap_or(word);
    quoted.starts_with('\'') && quoted_end(quoted.as_bytes(), 0, b'\'', false) == Ok(quoted.len())
}

/// Numeric equivalence and the string comparison used by the index advisor, without guessing parameters.
pub fn same_literal(a: &str, b: &str) -> bool {
    let plain = |v: &str| {
        let v = strip_outer_parens(v);
        v.strip_prefix(['n', 'N']).filter(|rest| rest.starts_with('\'')).unwrap_or(v).to_ascii_lowercase()
    };
    let (a, b) = (plain(a), plain(b));
    match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(x), Ok(y)) => x == y,
        _ => !a.is_empty() && a == b,
    }
}

/// Parameter and literal classification belongs to the requesting engine.
pub fn compared_to(
    grammar: &GrammarProfile,
    text: &str,
    table: &str,
    column: &str,
    wanted: impl Fn(&str) -> bool,
) -> bool {
    every_reading(grammar, text, |statement| statement.compared_to(table, column, &wanted))
}

/// Every equality must be supplied by a real operand of the statement, in every supported reading.
pub fn matches(grammar: &GrammarProfile, table: &str, filter: &str, text: &str) -> bool {
    let Some(conditions) = filter_equalities(filter) else { return false };
    every_reading(grammar, text, |statement| {
        conditions
            .iter()
            .all(|(column, literal)| statement.compared_to(table, column, |value| same_literal(value, literal)))
    })
}

/// Known predicate terms from sharing take precedence over a scrubbed SQL display.
pub fn captured_equalities(
    facts: Option<&culprit_model::catalog::IndexFilterFacts>,
    filter: Option<&str>,
) -> Option<Vec<(String, String)>> {
    match facts {
        Some(facts) => facts.equalities.clone(),
        None => filter.and_then(filter_equalities),
    }
}

/// A filter as people read it: "is_deleted = 0", or the definition without its brackets.
pub fn readable_filter(filter: &str) -> String {
    match filter_equalities(filter) {
        Some(conditions) => culprit_model::format::list(
            &conditions.iter().map(|(column, value)| format!("{column} = {value}")).collect::<Vec<_>>(),
        ),
        None => {
            let plain: String = filter.chars().filter(|c| !matches!(c, '[' | ']')).collect();
            plain.strip_prefix('(').and_then(|p| p.strip_suffix(')')).unwrap_or(&plain).to_string()
        }
    }
}

/// Coverage established before redaction stays attached to the statement that supplied it.
pub fn fits_index_filter_parts(
    grammar: &GrammarProfile,
    table: &str,
    filter: Option<&str>,
    filter_facts: Option<&culprit_model::catalog::IndexFilterFacts>,
    asking: &[(&str, &str)],
) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    if let Some(facts) = filter_facts {
        return !asking.is_empty() && asking.iter().all(|(id, _)| facts.matching_queries.iter().any(|q| q == id));
    }
    !asking.is_empty() && asking.iter().all(|(_, text)| matches(grammar, table, filter, text))
}

#[cfg(test)]
mod tests {
    use super::{filter_equalities, same_literal};

    #[test]
    fn exact_decimal_equality_keeps_every_significant_digit() {
        for (lhs, rhs) in [
            ("2.0", "(2)"),
            ("+0002.300e1", "23"),
            ("-.005", "-5E-3"),
            ("-0.00", "+0e34"),
            ("9007199254740993", "90071992547409930e-1"),
        ] {
            assert!(same_literal(lhs, rhs), "{lhs} and {rhs}");
        }
        for (lhs, rhs) in [
            ("9007199254740992", "9007199254740993"),
            ("1.0000000000000000001", "1.0000000000000000002"),
            ("1e400", "2e400"),
            ("1e-400", "0"),
            ("-1", "1"),
            ("'2'", "2"),
        ] {
            assert!(!same_literal(lhs, rhs), "{lhs} and {rhs}");
        }
    }

    #[test]
    fn quoted_values_need_the_same_contents_without_collation_evidence() {
        assert!(same_literal("N'it''s April'", "('it''s April')"));
        assert!(same_literal("n'April'", "'April'"));
        assert!(!same_literal("'April'", "'april'"));
        assert!(!same_literal("'April '", "'April'"));
    }

    #[test]
    fn unknown_or_malformed_literals_cannot_even_prove_themselves() {
        for value in ["@p", "?", "NaN", "inf", "1.2.3", ".", "1e", "1e9999999999999999999999", "'unfinished"] {
            assert!(!same_literal(value, value), "{value}");
            assert!(filter_equalities(&format!("tenant = {value}")).is_none(), "{value}");
        }
    }
}
