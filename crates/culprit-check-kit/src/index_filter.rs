//! Exact, deliberately limited static-predicate matching shared by checks and privacy-preserving evidence.
//! Unsupported expressions remain unknown; this is not an engine's general SQL predicate evaluator.

use culprit_model::GrammarProfile;
use culprit_model::catalog::IndexFilterFacts;
use culprit_model::dialect::{identifier_parts, quoted_end, skip_quoted_bytes};
use culprit_model::redact::{HiddenValues, public, redact_partition_parent};
use culprit_model::sql::{redact_key_for_grammar, split_top_level_and, strip_outer_parens};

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

/// Normalize a decimal coefficient and its power of ten without rounding or expanding exponents.
/// A string's case and spacing are evidence. The national prefix is independent of its contents.
#[derive(PartialEq, Eq)]
enum Literal<'a> {
    Quoted(&'a str),
    Decimal { negative: bool, digits: String, exponent: i64 },
}

impl<'a> Literal<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let value = value.trim();
        let quoted = value.strip_prefix(['n', 'N']).filter(|rest| rest.starts_with('\'')).unwrap_or(value);
        if quoted.starts_with('\'') {
            return (quoted_end(quoted.as_bytes(), 0, b'\'', false) == Ok(quoted.len()))
                .then_some(Self::Quoted(quoted));
        }
        Self::decimal(value)
    }

    fn decimal(value: &str) -> Option<Self> {
        let negative = value.starts_with('-');
        let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
        let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
            Some((mantissa, power)) => (mantissa, power.parse::<i64>().ok()?),
            None => (unsigned, 0),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        if (whole.is_empty() && fraction.is_empty())
            || !whole.bytes().chain(fraction.bytes()).all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let mut digits: String = whole.chars().chain(fraction.chars()).skip_while(|c| *c == '0').collect();
        if digits.is_empty() {
            return Some(Self::Decimal { negative: false, digits, exponent: 0 });
        }
        let significant = digits.trim_end_matches('0').len();
        let trailing = i64::try_from(digits.len() - significant).ok()?;
        let scale = i64::try_from(fraction.len()).ok()?;
        digits.truncate(significant);
        let exponent = exponent.checked_add(trailing - scale)?;
        Some(Self::Decimal { negative, digits, exponent })
    }
}

pub fn is_literal(word: &str) -> bool {
    Literal::parse(word).is_some()
}

pub fn same_literal(a: &str, b: &str) -> bool {
    let Some(left) = Literal::parse(strip_outer_parens(a)) else { return false };
    Literal::parse(strip_outer_parens(b)).is_some_and(|right| left == right)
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
    matches_predicate(grammar, table, text, &conditions, same_literal)
}

/// A single reading must prove every operand. Parse each statement once per grammar mode.
pub fn matches_predicate(
    grammar: &GrammarProfile,
    table: &str,
    text: &str,
    conditions: &[(String, String)],
    matches: impl Fn(&str, &str) -> bool,
) -> bool {
    !conditions.is_empty()
        && every_reading(grammar, text, |statement| {
            conditions
                .iter()
                .all(|(column, literal)| statement.compared_to(table, column, |value| matches(value, literal)))
        })
}

/// Known predicate terms from sharing take precedence over a scrubbed SQL display.
pub fn captured_equalities(
    facts: Option<&culprit_model::catalog::IndexFilterFacts>,
    filter: Option<&str>,
) -> Option<Vec<(String, String)>> {
    let filter = filter.filter(|sql| !sql.trim().is_empty())?;
    let terms = match facts {
        Some(facts) => facts.equalities.clone()?,
        None => filter_equalities(filter)?,
    };
    (!terms.is_empty() && terms.iter().all(|(column, value)| !column.trim().is_empty() && !value.trim().is_empty()))
        .then_some(terms)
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

/// Mask literal values on a catalog index while retaining filter matching facts for redacted scans.
pub fn redact_index_stat<'a>(
    index: &mut culprit_model::catalog::IndexStat,
    queries: impl Fn() -> Vec<(&'a str, &'a str)>,
    grammar: &GrammarProfile,
    hidden: &mut HiddenValues,
) {
    let culprit_model::catalog::IndexStat {
        schema,
        table,
        name,
        kind,
        columns,
        include,
        filter,
        is_unique,
        is_primary_key,
        is_exclusion,
        is_clustered,
        is_disabled,
        state,
        maintained,
        has_statistics,
        size_bytes,
        reads,
        writes,
        seeks,
        scans,
        lookups,
        last_read,
        definition,
        created_at_latest,
        unread_days,
        partition_of,
        missing_parts,
        opclasses,
        counters_since,
        filter_facts,
    } = index;
    public((schema, &table, name, kind, include, is_unique, is_primary_key, is_clustered, is_disabled));
    for key in columns {
        *key = redact_key_for_grammar(key, grammar);
    }
    public((state, maintained, has_statistics, size_bytes, reads, writes, seeks, scans, lookups, last_read));
    public((is_exclusion, created_at_latest, unread_days, missing_parts, opclasses, counters_since));
    redact_partition_parent(partition_of, grammar);
    let redact_expr = |text: &str| culprit_model::sql::redact_expression_for_grammar(text, grammar);
    let redact_stmt = |text: &str| culprit_model::sql::redact_sql_for_grammar(text, grammar);
    if let Some(IndexFilterFacts { fingerprint, matching_queries, equalities }) = filter_facts {
        public(matching_queries);
        *fingerprint = hidden.label("filter", fingerprint).into();
        for (_, value) in equalities.iter_mut().flatten() {
            *value = redact_expr(value);
        }
    } else if let Some(filter) = filter.as_deref() {
        *filter_facts = Some(IndexFilterFacts {
            fingerprint: hidden.label("filter", filter).into(),
            matching_queries: queries()
                .into_iter()
                .filter(|(_, text)| matches(grammar, table, filter, text))
                .map(|(id, _)| id.to_owned())
                .collect(),
            equalities: filter_equalities(filter)
                .map(|pairs| pairs.into_iter().map(|(column, value)| (column, redact_expr(&value))).collect()),
        });
    }
    *filter = filter.as_deref().map(redact_expr);
    *definition = definition.as_deref().map(redact_stmt);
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

    #[test]
    fn filters_made_of_literal_equalities() {
        let pairs =
            |f: &str| filter_equalities(f).map(|v| v.into_iter().map(|(c, l)| format!("{c}={l}")).collect::<Vec<_>>());
        assert_eq!(pairs("([is_deleted]=(0))"), Some(vec!["is_deleted=0".to_string()]));
        assert_eq!(
            pairs("([status]='open' AND [kind]=(2))"),
            Some(vec!["status='open'".to_string(), "kind=2".to_string()])
        );
        assert_eq!(pairs("([customer_id] IS NOT NULL)"), None);
        assert_eq!(pairs("([is_deleted]=(0) AND [due_at]>=getdate())"), None);
        assert_eq!(pairs("([status]<>'closed')"), None);
    }
}
