//! A catalog's schema slot is a database name on one-part relation grammars.
//! Apply the same owner token to both sides of each catalog join after analysis.

use super::{GrammarProfile, SensitiveKind, Snapshot, StampLookup};

pub(super) fn redact_namespaces(snapshot: &mut Snapshot, grammar: &GrammarProfile, lookup: &StampLookup<'_>) {
    if !grammar.two_part_relation_leads_with_database {
        return;
    }
    let project = |schema: &mut String| {
        if !schema.is_empty()
            && !grammar.redact_two_part_builtin_qualifiers.iter().any(|name| name.eq_ignore_ascii_case(schema))
        {
            *schema = lookup.mask(SensitiveKind::DatabaseName, schema);
        }
    };
    for table in &mut snapshot.tables {
        project(&mut table.schema);
    }
    for column in &mut snapshot.columns {
        project(&mut column.schema);
    }
    for index in &mut snapshot.indexes {
        project(&mut index.schema);
    }
    for key in &mut snapshot.foreign_keys {
        project(&mut key.schema);
        project(&mut key.ref_schema);
    }
    for missing in &mut snapshot.missing_indexes {
        project(&mut missing.schema);
    }
    for statistics in &mut snapshot.statistics {
        project(&mut statistics.schema);
    }
    for constraint in &mut snapshot.constraints {
        project(&mut constraint.schema);
    }
    for histogram in snapshot.histograms.iter_mut().flatten() {
        project(&mut histogram.schema);
    }
}
