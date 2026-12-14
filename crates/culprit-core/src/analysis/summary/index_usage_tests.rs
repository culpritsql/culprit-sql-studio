use crate::SnapshotDraft;
use crate::analysis::waits::snapshot_with;
use culprit_model::EngineAccess;
use culprit_model::finding::PlanIndexUse;
use culprit_model::plan::{PlanNode, PlanRelationName, PlanWire, SqlIdent};
use culprit_portable_roster::engine_ids;

fn access(schema: &str, table: &str, index: &str) -> SnapshotDraft {
    let mut snapshot = snapshot_with(engine_ids::POSTGRES);
    snapshot.indexes.truncate(1);
    let row = &mut snapshot.indexes[0];
    row.schema = schema.into();
    row.table = table.into();
    row.name = index.into();

    let mut plan = crate::test_support::plan_fixture(snapshot.server.engine.clone());
    plan.root.object = Some(format!("{schema}.{table}"));
    plan.root.index = Some(index.into());
    plan.root.names.relation = Some(PlanRelationName {
        catalog: None,
        schema: Some(SqlIdent::new(schema).unwrap()),
        relation: SqlIdent::new(table).unwrap(),
    });
    plan.root.names.index = Some(SqlIdent::new(index).unwrap());
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(1);
    queries[0].plan = Some(PlanWire::new(plan).unwrap());
    snapshot
}

fn usage(snapshot: &SnapshotDraft) -> Vec<PlanIndexUse> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    super::summarize_in(snapshot, &[], EngineAccess::admitted(owner)).index_usage
}

fn edit_root(snapshot: &mut SnapshotDraft, edit: impl FnOnce(&mut PlanNode)) {
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let mut plan = query.plan.as_ref().unwrap().portable().clone();
    edit(&mut plan.root);
    query.plan = Some(PlanWire::new(plan).unwrap());
}

#[test]
fn dotted_index_identities_keep_catalog_spelling_query_rank_and_operator_order() {
    let mut snapshot = access("sales", "eu.orders", r#"ix.["region"]"#);
    let mut other = snapshot.indexes[0].clone();
    other.schema = "sales.eu".into();
    other.table = "orders".into();
    snapshot.indexes.push(other);
    edit_root(&mut snapshot, |root| {
        root.op = "Seek".into();
        let mut second = root.clone();
        second.id = 2;
        second.op = "Read".into();
        let relation = second.names.relation.as_mut().unwrap();
        relation.schema = Some(SqlIdent::new("sales.eu").unwrap());
        relation.relation = SqlIdent::new("orders").unwrap();
        // Both accesses have the same display text. A second operator may have none.
        let mut repeat = root.clone();
        repeat.id = 3;
        let mut scan = root.clone();
        scan.id = 4;
        scan.object = None;
        scan.index = None;
        scan.op = "Scan".into();
        root.children = vec![second, repeat, scan];
    });
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let original = queries.pop().unwrap();
    for (id, elapsed) in [("small", 1.0), ("first", 7.0), ("second", 7.0)] {
        let mut query = original.clone();
        query.id = id.into();
        query.total_time_ms = elapsed;
        queries.push(query);
    }
    let uses = usage(&snapshot);
    assert_eq!(uses.len(), 6);
    for (pair, id) in uses.as_chunks::<2>().0.iter().zip(["first", "second", "small"]) {
        for row in pair {
            assert_eq!(row.query_id, id);
            assert_eq!(row.index, r#"ix.["region"]"#);
        }
        assert_eq!((pair[0].schema.as_str(), pair[0].table.as_str()), ("sales", "eu.orders"));
        assert_eq!(pair[0].ops, ["Seek", "Scan"]);
        assert_eq!((pair[1].schema.as_str(), pair[1].table.as_str()), ("sales.eu", "orders"));
        assert_eq!(pair[1].ops, ["Read"]);
    }
}

#[test]
fn duplicate_or_case_distinct_index_candidates_never_resolve_by_catalog_order() {
    let mut snapshot = access("shop", "orders", "ix_customer");
    snapshot.indexes[0].name = "IX_Customer".into();
    assert_eq!(usage(&snapshot)[0].index, "IX_Customer");
    for name in ["IX_Customer", "ix_customer"] {
        let mut other = snapshot.indexes[0].clone();
        other.name = name.into();
        snapshot.indexes.push(other);
        assert!(usage(&snapshot).is_empty());
        snapshot.indexes.reverse();
        assert!(usage(&snapshot).is_empty());
        snapshot.indexes.remove(0);
    }
    let mut other = snapshot.indexes[0].clone();
    other.schema = "other".into();
    snapshot.indexes.push(other);
    assert_eq!(usage(&snapshot)[0].schema, "shop");
    edit_root(&mut snapshot, |root| root.names.relation.as_mut().unwrap().schema = None);
    assert!(usage(&snapshot).is_empty());
}

#[test]
fn index_display_labels_cannot_replace_missing_or_foreign_evidence() {
    let mut snapshot = access("public", "orders", "ix_customer");
    let own_database = SqlIdent::new(snapshot.server.database.clone()).unwrap();
    edit_root(&mut snapshot, |root| root.names.relation.as_mut().unwrap().catalog = Some(own_database));
    assert_eq!(usage(&snapshot).len(), 1);
    let original = snapshot.queries()[0].plan.as_ref().unwrap().clone();
    let missing: [fn(&mut PlanNode); 4] = [
        |root| root.names.index = None,
        |root| root.names.relation = None,
        |root| root.names.relation.as_mut().unwrap().schema = None,
        |root| root.names.relation.as_mut().unwrap().catalog = Some(SqlIdent::new("foreign").unwrap()),
    ];
    for edit in missing {
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(original.clone());
        edit_root(&mut snapshot, edit);
        assert!(usage(&snapshot).is_empty());
    }
    snapshot.workload.as_mut().unwrap().queries[0].plan =
        Some(crate::analysis::plan_fixture::for_owner(&original, engine_ids::MYSQL));
    assert!(usage(&snapshot).is_empty());
    snapshot.workload.as_mut().unwrap().queries[0].plan = Some(original);
    snapshot.indexes.clear();
    assert!(usage(&snapshot).is_empty());
}

#[test]
fn index_usage_requires_one_nonblank_query_id_across_the_whole_workload() {
    let mut snapshot = access("public", "orders", "ix_customer");
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let original = queries.pop().unwrap();
    for (id, planned) in [("", true), ("  ", true), ("dup", true), ("dup", false), ("DUP", true)] {
        let mut query = original.clone();
        query.id = id.into();
        if !planned {
            query.plan = None;
        }
        queries.push(query);
    }
    for _ in 0..2 {
        let uses = usage(&snapshot);
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].query_id, "DUP");
        snapshot.workload.as_mut().unwrap().queries.reverse();
    }
}

#[test]
fn bitmap_index_usage_requires_one_catalog_owner_for_the_recorded_heap() {
    let mut snapshot = access("sales.eu", "orders", "ix.customer");
    let source = serde_json::json!({"Plan": {
        "Node Type": "Bitmap Heap Scan", "Schema": "sales.eu", "Relation Name": "orders",
        "Plans": [{
            "Node Type": "BitmapAnd", "Parent Relationship": "Outer",
            "Plans": [{"Node Type": "Bitmap Index Scan", "Parent Relationship": "Member", "Index Name": "ix.customer"}]
        }]
    }});
    let decoded =
        culprit_postgres_portable::plan::from_value(&source, culprit_model::plan::PlanKind::Estimated, None, None)
            .unwrap();
    snapshot.workload.as_mut().unwrap().queries[0].plan = Some(PlanWire::new(decoded.plan).unwrap());
    let mut other = snapshot.indexes[0].clone();
    other.schema = "archive".into();
    snapshot.indexes.push(other);
    let uses = usage(&snapshot);
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].schema, "sales.eu");
    assert_eq!(uses[0].table, "orders");
    assert_eq!(uses[0].index, "ix.customer");
    assert_eq!(uses[0].ops, ["Bitmap Index Scan"]);

    snapshot.indexes[1].schema = "sales.eu".into();
    assert!(usage(&snapshot).is_empty());
}
