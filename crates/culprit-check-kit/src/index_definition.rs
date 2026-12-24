//! Portable structural comparison of two index definitions across snapshots or environments.

use culprit_model::EngineOwners;
use culprit_model::catalog::IndexStat;
use culprit_model::dialect::{DoubleQuote, GrammarProfile, IdentifierQuote};
use culprit_model::sql::{redact_expression_for_grammar, same_predicate};

/// Which leading keys must all be bound by equality before an ordered suffix can be used.
/// A layout the source did not establish cannot prove equivalence or a seek.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum KeyLayout<'a> {
    Ordered,
    HashGroup(&'a [String]),
    Unknown,
}

impl KeyLayout<'_> {
    pub fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::Ordered, Self::Ordered) => true,
            (Self::HashGroup(a), Self::HashGroup(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
            }
            _ => false,
        }
    }

    pub fn can_seek(self, equality: &[String]) -> bool {
        match self {
            Self::Ordered => true,
            Self::HashGroup(keys) => keys.iter().all(|key| equality.iter().any(|e| e.eq_ignore_ascii_case(key))),
            Self::Unknown => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexDefinitionMatch {
    Same,
    Different,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactedFilterComparison {
    Drift,
    History,
}

/// Borrowed structural fields of a catalog index used to compare definitions across scans or environments.
#[derive(Clone, Copy)]
pub struct IndexDefinition<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub kind: &'a str,
    pub is_unique: bool,
    pub is_primary_key: bool,
    pub is_disabled: bool,
    pub columns: &'a [String],
    pub opclasses: Option<&'a [String]>,
    pub filter: Option<&'a str>,
    pub has_filter_facts: bool,
    pub include: &'a [String],
}

impl<'a> From<&'a IndexStat> for IndexDefinition<'a> {
    fn from(index: &'a IndexStat) -> Self {
        Self {
            schema: &index.schema,
            table: &index.table,
            kind: &index.kind,
            is_unique: index.is_unique,
            is_primary_key: index.is_primary_key,
            is_disabled: index.is_disabled,
            columns: &index.columns,
            opclasses: index.opclasses.as_deref(),
            filter: index.filter.as_deref(),
            has_filter_facts: index.filter_facts.is_some(),
            include: &index.include,
        }
    }
}

/// Compare usable definitions regardless of name or usage counters. A known difference outweighs missing evidence.
pub fn compare_index_definition(
    grammar: &GrammarProfile,
    a: &IndexDefinition<'_>,
    b: &IndexDefinition<'_>,
    sharding: IndexDefinitionMatch,
    redacted: RedactedFilterComparison,
) -> IndexDefinitionMatch {
    let matching_catalog = a.schema.eq_ignore_ascii_case(b.schema)
        && a.table.eq_ignore_ascii_case(b.table)
        && a.kind.eq_ignore_ascii_case(b.kind)
        // Effective uniqueness: a primary key counts as a unique index.
        && (a.is_unique || a.is_primary_key) == (b.is_unique || b.is_primary_key)
        && a.is_disabled == b.is_disabled
        && same_ordered_parts(a.columns, b.columns)
        && same_ordered_parts(non_default_opclasses(a), non_default_opclasses(b))
        && same_filter(grammar, a, b, redacted)
        && sorted_includes(a) == sorted_includes(b);
    if !matching_catalog {
        return IndexDefinitionMatch::Different;
    }
    // Two shared copies show `?` for the value in a filter, so equal texts can stand for different values.
    let hides_value =
        |index: &IndexDefinition<'_>| index.has_filter_facts && index.filter.is_some_and(shows_hidden_value);
    match sharding {
        IndexDefinitionMatch::Same if hides_value(a) || hides_value(b) => IndexDefinitionMatch::Unknown,
        sharding => sharding,
    }
}

fn shows_hidden_value(filter: &str) -> bool {
    filter.contains(['?', '…'])
}

fn same_ordered_parts(a: &[String], b: &[String]) -> bool {
    // Ignores case in the whole key and operator class, also in expression literals and quoted names.
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn non_default_opclasses<'a>(index: &IndexDefinition<'a>) -> &'a [String] {
    // The catalog projection encodes default comparison classes as None or as empty slots.
    index.opclasses.filter(|ops| ops.iter().any(|op| !op.is_empty())).unwrap_or_default()
}

fn same_filter(
    grammar: &GrammarProfile,
    a: &IndexDefinition<'_>,
    b: &IndexDefinition<'_>,
    redacted: RedactedFilterComparison,
) -> bool {
    let (a_text, b_text) = (a.filter, b.filter);
    if a.has_filter_facts || b.has_filter_facts {
        // Only a shared copy has filter facts, because its values are hidden. The other side hides its values here too,
        // so that a value that only one side shows doesn't count as a change.
        let [a, b] = [a_text, b_text].map(|text| redact_expression_for_grammar(text.unwrap_or_default(), grammar));
        return match redacted {
            RedactedFilterComparison::Drift => drift_filter_spelling(grammar, &a) == drift_filter_spelling(grammar, &b),
            RedactedFilterComparison::History => a.eq_ignore_ascii_case(&b),
        };
    }
    match (a_text, b_text) {
        // Token comparison strips only whole-predicate wrappers. It cannot equate `(a) AND b` with `a AND b`.
        (Some(a), Some(b)) => same_predicate(grammar, a, b),
        (None, None) => true,
        _ => false,
    }
}

fn is_grammar_identifier_quote(grammar: &GrammarProfile, c: char) -> bool {
    match c {
        '"' => {
            matches!(grammar.strict_identifier_quote, IdentifierQuote::DoubleQuoteDoubling)
                || matches!(grammar.default_double_quote, DoubleQuote::Identifier)
                || grammar.ansi_quotes_sql_mode
        }
        '[' | ']' => {
            matches!(grammar.strict_identifier_quote, IdentifierQuote::BracketDoubling)
                || grammar.accept_bracket_identifiers
        }
        '`' => {
            matches!(
                grammar.strict_identifier_quote,
                IdentifierQuote::BacktickBackslash | IdentifierQuote::BacktickDoubling
            ) || grammar.accept_backtick_identifiers
        }
        _ => false,
    }
}

fn drift_filter_spelling(grammar: &GrammarProfile, filter: &str) -> String {
    filter
        .chars()
        .filter(|&c| !c.is_whitespace() && !matches!(c, '(' | ')') && !is_grammar_identifier_quote(grammar, c))
        .collect::<String>()
        .to_ascii_lowercase()
}

fn sorted_includes(index: &IndexDefinition<'_>) -> Vec<String> {
    let mut columns: Vec<_> = index.include.iter().map(|column| column.to_ascii_lowercase()).collect();
    columns.sort_unstable();
    columns
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::profile::engine;

    fn sample_def<'a>(columns: &'a [String], include: &'a [String]) -> IndexDefinition<'a> {
        IndexDefinition {
            schema: "app",
            table: "orders",
            kind: "btree",
            is_unique: false,
            is_primary_key: false,
            is_disabled: false,
            columns,
            opclasses: None,
            filter: None,
            has_filter_facts: false,
            include,
        }
    }

    #[test]
    fn identical_definitions_match_despite_different_include_order() {
        let grammar = engine().grammar();
        let cols = vec!["customer_id".into()];
        let inc_a = vec!["b".into(), "a".into()];
        let inc_b = vec!["A".into(), "B".into()];
        let a = sample_def(&cols, &inc_a);
        let b = sample_def(&cols, &inc_b);
        assert_eq!(
            compare_index_definition(grammar, &a, &b, IndexDefinitionMatch::Same, RedactedFilterComparison::Drift),
            IndexDefinitionMatch::Same
        );
        assert_eq!(
            compare_index_definition(grammar, &a, &b, IndexDefinitionMatch::Unknown, RedactedFilterComparison::Drift),
            IndexDefinitionMatch::Unknown
        );
    }

    #[test]
    fn drift_filter_spelling_uses_grammar_quote_delimiters() {
        let grammar = engine().grammar();
        assert_eq!(drift_filter_spelling(grammar, r#"("status" = 'open')"#), "status='open'");
        assert_eq!(drift_filter_spelling(grammar, "([status] = 'open')"), "[status]='open'");
    }
}
