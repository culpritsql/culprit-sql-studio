//! Shared pure projections from native catalog telemetry into `Snapshot` model types so live scans and archived
//! synthesis interpret the same schema, collation, operator-class, foreign-key, constraint, and sequence facts.

use crate::ConstraintIssue;
use crate::telemetry::{MeasurementValue, NativeCatalogCounters, NativeCounterSet};

/// Counter value as `f64` when present and parseable.
pub fn counter_number(set: &NativeCounterSet, key: &str) -> Option<f64> {
    match &set.counters.iter().find(|sample| sample.key == key)?.value {
        MeasurementValue::Integer(raw) => raw.parse::<f64>().ok(),
        MeasurementValue::Real(value) => Some(*value),
    }
}

/// Appends `issue` to `issues` without duplicating `(schema, table, name, kind)` when both `ForeignKeys` and
/// `CheckConstraints` (`UnvalidatedConstraints`) report the same `NOT VALID` foreign key.
pub fn push_unique_constraint_issue(issues: &mut Vec<ConstraintIssue>, issue: ConstraintIssue) {
    if let Some(existing) = issues.iter_mut().find(|existing| {
        existing.schema == issue.schema
            && existing.table == issue.table
            && existing.name == issue.name
            && existing.kind == issue.kind
    }) {
        existing.inheritance_child |= issue.inheritance_child;
        existing.disabled |= issue.disabled;
    } else {
        issues.push(issue);
    }
}
