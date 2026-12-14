//! Core fixture tests for portable index refinement rules in `culprit_checks::refine::indexes`.

pub(super) use culprit_checks::refine::RefinePolicy::Indexes as Rule;
pub(super) use culprit_checks::refine::indexes::Policy;

#[cfg(test)]
mod identity_tests {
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
        let current = crate::Snapshot::try_from(s.clone()).unwrap();
        let base = current.base();
        let one = base.table_match(Some("one"), "orders").unwrap().position();
        let two = base.table_match(Some("two"), "orders").unwrap().position();
        let bare = base.table_match(None, "orders").unwrap().position();
        assert_eq!(one, Some(0));
        assert_eq!(two, Some(1));
        assert_eq!(bare, None);
        assert_ne!(one, bare);
        assert_ne!(bare, one);
        assert_ne!(one, two);
        assert_eq!(base.table_match(Some("one"), "orders").unwrap().position(), one);
        s.tables.pop();
        let unique = crate::Snapshot::try_from(s).unwrap();
        assert_eq!(unique.base().table_match(None, "orders").unwrap().position(), one);
    }
}
