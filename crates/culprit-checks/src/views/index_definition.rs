use culprit_core::{IndexStat, dialect::GrammarProfile, sql::same_predicate};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IndexDefinitionMatch {
    Same,
    Different,
    Unknown,
}

#[derive(Clone, Copy)]
pub(super) enum RedactedFilterComparison {
    Drift,
    History,
}

/// Compare usable definitions regardless of name or usage counters. A known difference outweighs missing evidence.
pub(super) fn compare_index_definition(
    grammar: &GrammarProfile,
    a: &IndexStat,
    b: &IndexStat,
    redacted: RedactedFilterComparison,
) -> IndexDefinitionMatch {
    let matching_catalog = a.schema.eq_ignore_ascii_case(&b.schema)
        && a.table.eq_ignore_ascii_case(&b.table)
        && a.kind.eq_ignore_ascii_case(&b.kind)
        // Legacy comparison uses effective uniqueness and cannot distinguish a primary-key constraint.
        && (a.is_unique || a.is_primary_key) == (b.is_unique || b.is_primary_key)
        && a.is_disabled == b.is_disabled
        && same_ordered_parts(&a.columns, &b.columns)
        && same_ordered_parts(non_default_opclasses(a), non_default_opclasses(b))
        && same_filter(grammar, a, b, redacted)
        && sorted_includes(a) == sorted_includes(b);
    if !matching_catalog {
        return IndexDefinitionMatch::Different;
    }
    if a.same_sharding(b) {
        return IndexDefinitionMatch::Same;
    }
    // DocDB storage is read separately from the index catalog. A missing reading cannot establish a rename.
    if a.docdb.is_none() || b.docdb.is_none() { IndexDefinitionMatch::Unknown } else { IndexDefinitionMatch::Different }
}

fn same_ordered_parts(a: &[String], b: &[String]) -> bool {
    // Legacy comparison folds whole keys and operator classes, including expression literals and quoted names.
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn non_default_opclasses(index: &IndexStat) -> &[String] {
    // The catalog projection encodes default comparison classes as None or as empty slots.
    index.opclasses.as_deref().filter(|ops| ops.iter().any(|op| !op.is_empty())).unwrap_or_default()
}

fn same_filter(grammar: &GrammarProfile, a: &IndexStat, b: &IndexStat, redacted: RedactedFilterComparison) -> bool {
    let (a_text, b_text) = (a.filter.as_deref(), b.filter.as_deref());
    if a.filter_facts.is_some() || b.filter_facts.is_some() {
        // Retain each view's historical comparison of displayed text for shared snapshots.
        let (a, b) = (a_text.unwrap_or_default(), b_text.unwrap_or_default());
        return match redacted {
            RedactedFilterComparison::Drift => drift_filter_spelling(a) == drift_filter_spelling(b),
            RedactedFilterComparison::History => a.eq_ignore_ascii_case(b),
        };
    }
    match (a_text, b_text) {
        // Token comparison strips only whole-predicate wrappers. It cannot equate `(a) AND b` with `a AND b`.
        (Some(a), Some(b)) => same_predicate(grammar, a, b),
        (None, None) => true,
        _ => false,
    }
}

fn drift_filter_spelling(filter: &str) -> String {
    filter
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '[' | ']' | '"' | '`' | '(' | ')'))
        .collect::<String>()
        .to_ascii_lowercase()
}

fn sorted_includes(index: &IndexStat) -> Vec<String> {
    let mut columns: Vec<_> = index.include.iter().map(|column| column.to_ascii_lowercase()).collect();
    columns.sort_unstable();
    columns
}
