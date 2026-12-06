//! Shared pure projections from native catalog telemetry into `Snapshot` model types so live scans and archived
//! synthesis interpret the same schema, collation, operator-class, foreign-key, constraint, and sequence facts.

use crate::ConstraintIssue;

pub(crate) use culprit_model::native_counters::counter_number;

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
