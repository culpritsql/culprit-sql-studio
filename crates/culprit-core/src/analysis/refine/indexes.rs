//! Core fixture tests for portable index refinement rules in `culprit_checks::refine::indexes`.

pub(super) use culprit_checks::refine::RefinePolicy::Indexes as Rule;
pub(super) use culprit_checks::refine::indexes::{Policy, same_table};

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
