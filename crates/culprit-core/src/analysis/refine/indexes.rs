//! Core fixture tests for portable index refinement rules in `culprit_checks::refine::indexes`.

use super::PolicyRule;
use culprit_checks::refine::RefinePolicy;
pub(super) use culprit_checks::refine::indexes::{Policy, same_table};

#[allow(non_snake_case)]
pub(super) fn Rule(policy: Policy) -> PolicyRule {
    PolicyRule(RefinePolicy::Indexes(policy))
}

#[cfg(test)]
mod identity_tests {
    use super::same_table;
    use crate::SnapshotDraft as Snapshot;
    #[test]
    fn neither_direction_of_an_unqualified_ambiguous_name_establishes_one_table() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let mut table = s.tables[0].clone();
        table.schema = "one".into();
        table.name = "orders".into();
        let mut other = table.clone();
        other.schema = "two".into();
        s.tables = vec![table, other];
        assert!(!same_table(&s.tables, "one.orders", "orders"));
        assert!(!same_table(&s.tables, "orders", "one.orders"));
        assert!(!same_table(&s.tables, "one.orders", "two.orders"));
        assert!(same_table(&s.tables, "one.orders", "one.orders"));
        s.tables.pop();
        assert!(same_table(&s.tables, "one.orders", "orders"));
    }
}
