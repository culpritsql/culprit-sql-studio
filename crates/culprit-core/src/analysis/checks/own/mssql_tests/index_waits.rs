//! Which statements SQL Server's checks of index waits and lock escalations name, over Core's rows and plans.
use crate::{
    SnapshotDraft as Snapshot,
    analysis::{checks::test_own_run, plan_fixture},
};
use culprit_check_kit::statement_handle::app_statements;
use culprit_model::{EngineRefusal, Roster, catalog::ForeignKey, time::ResetMarker};
use culprit_mssql::{
    catalog::index_operations::contention::{IndexContention, workload::IndexWorkload},
    hot_rows::{self, ContentionRead},
    lock_escalations::{self, ReadLockEvidence},
};
use culprit_portable_roster::{AnyNativePlan, engine_ids};

fn contended_snapshot() -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(engine_ids::MSSQL);
    snapshot.indexes.iter_mut().for_each(|i| i.native = None);
    let index = &mut snapshot.indexes[0];
    index.native =
        Some(IndexContention { row_lock_waits: 3.0, row_lock_wait_ms: 20_000.0, ..Default::default() }.into());
    let qualified = format!("{}.{}", index.schema, index.table);
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {qualified}");
    query.waits = vec![crate::WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_ms: Some(10_000.0),
        tasks: Some(1.0),
        wait_type: None,
    }];
    *queries = vec![query];
    snapshot
}

#[test]
fn hot_rows_do_not_name_monitored_catalog_reads() {
    let mut snapshot = contended_snapshot();
    let index = &mut snapshot.indexes[0];
    index.schema = "sys".into();
    index.table = "objects".into();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM sys.objects WHERE object_id = 42".into();
    query.plan = None;
    let findings = test_own_run(&hot_rows::DECLARATION, &snapshot);
    assert_eq!(findings.len(), 1, "The counters still establish contention");
    assert!(findings[0].queries.is_empty(), "A catalog read is not application work");
}

/// A host that doesn't have the plan's engine refuses the whole scan before any check runs. So this asks the pairing of
/// the statements with their plans, which doesn't rely on that.
#[test]
fn a_refused_plan_names_the_same_statements_as_no_plan() {
    let mut snapshot = contended_snapshot();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let plan = query.plan.as_mut().unwrap();
    *plan = plan_fixture::for_owner(plan, engine_ids::POSTGRES);
    plan_fixture::edit(plan, |plan| {
        plan.root.object = Some("shop.unrelated".into());
        plan.root.children.clear();
    });
    let id = query.id.clone();
    let sql_server = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let with_postgres = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap();
    let named = |snapshot: &Snapshot, roster: &Roster| {
        with_index_workload(snapshot, roster, |workload| {
            let read = ContentionRead::observe(&snapshot.index_counters(), None, None, workload);
            read.statements.into_iter().map(|statement| statement.id).collect::<Vec<_>>()
        })
    };
    assert_eq!(
        crate::ResolvedSnapshot::resolve(&snapshot, &sql_server).err(),
        Some(EngineRefusal::UnknownEngine { tag: "postgres".into() }),
    );
    assert!(named(&snapshot, &with_postgres).is_empty(), "A plan that counts says which tables its statement reads");
    assert_eq!(named(&snapshot, &sql_server), std::slice::from_ref(&id));
    snapshot.workload.as_mut().unwrap().queries[0].plan = None;
    assert_eq!(named(&snapshot, &sql_server), std::slice::from_ref(&id));
    let found = test_own_run(&hot_rows::DECLARATION, &snapshot);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].queries.iter().map(|query| query.id.clone()).collect::<Vec<_>>(), [id]);
}

#[test]
fn child_table_escalation_without_direct_sql_names_unindexed_parent_foreign_key() {
    let mut s: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    s.indexes.retain(|idx| {
        !(idx.schema == "shop" && idx.table == "order_items" && idx.columns.first().is_some_and(|c| c == "order_id"))
    });
    let target_idx = s.indexes.iter_mut().find(|idx| idx.schema == "shop" && idx.table == "order_items").unwrap();
    target_idx.native = Some(
        IndexContention {
            lock_escalations: 12.0,
            row_lock_waits: 40.0,
            row_lock_wait_ms: 8_000.0,
            reset: ResetMarker::Unknown,
            ..Default::default()
        }
        .into(),
    );
    if !s.foreign_keys.iter().any(|fk| fk.table == "order_items" && fk.columns == vec!["order_id".to_string()]) {
        s.foreign_keys.push(ForeignKey {
            name: "fk_order_items_order".into(),
            schema: "shop".into(),
            table: "order_items".into(),
            columns: vec!["order_id".into()],
            ref_schema: "shop".into(),
            ref_table: "orders".into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        });
    }
    if let Some(w) = &mut s.workload {
        w.queries.retain(|q| !q.text.contains("order_items"));
        if let Some(q) = w.queries.first_mut() {
            q.text = "DELETE FROM shop.orders WHERE created_at < @cutoff".into();
            q.rows = Some(2_500.0);
            q.executions = 1.0;
        }
    }
    let findings = test_own_run(&lock_escalations::DECLARATION, &s);
    let finding = findings.iter().find(|f| f.id == "lock-escalations:shop.order_items").unwrap();
    assert!(finding.summary.contains("order_id"), "{}", finding.summary);
    assert!(finding.summary.contains("shop.orders"), "{}", finding.summary);
    assert!(!finding.queries.is_empty());
}

/// The statements with those plans that a host with these engines admits.
fn with_index_workload<R>(snapshot: &Snapshot, roster: &Roster, read: impl FnOnce(&IndexWorkload<'_>) -> R) -> R {
    let plans = culprit_model::CheckEngines::Admitted(roster).plans();
    let paired = snapshot.checked_pair().unwrap();
    let statements = app_statements(paired.base(), snapshot.queries(), plans, |native| match native {
        AnyNativePlan::Mssql(own) => Some(&**own),
        _ => None,
    });
    read(&IndexWorkload::new(paired.base(), statements.unwrap()))
}

fn read_candidates(snapshot: &Snapshot) -> Vec<(usize, Option<ReadLockEvidence>)> {
    with_index_workload(snapshot, &culprit_portable_roster::builtin_roster(), |workload| {
        workload.read_candidates("shop", "orders")
    })
}

#[test]
fn prefetch_must_belong_to_the_nested_loop_feeding_the_selected_lookup() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(1);
    queries[0].text = "SELECT id FROM shop.orders".into();
    queries[0].plans.clear();
    queries[0].plan_history = None;

    for (flag, note, lookup, expected) in [
        ("", r#"<!-- WithUnorderedPrefetch="1" -->"#, "orders", false),
        (r#"WithUnorderedPrefetch="1""#, "", "customers", false),
        (r#"WithOrderedPrefetch="false""#, "", "orders", false),
        (r#"WithOrderedPrefetch="1" WithUnorderedPrefetch="1""#, "", "orders", false),
        (r#"WithOrderedPrefetch="1" WithUnorderedPrefetch="unknown""#, "", "orders", false),
        (r#"WithOrderedPrefetch="true""#, "", "orders", true),
        (r#"WithUnorderedPrefetch="1""#, "", "orders", true),
    ] {
        let xml = format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements>
            <StmtSimple StatementText="SELECT id FROM shop.orders" StatementSubTreeCost="1">
            <QueryPlan>{note}<RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join">
                <NestedLoops {flag}>
                    <RelOp NodeId="1" PhysicalOp="Index Seek"><IndexScan>
                        <Object Schema="[shop]" Table="[orders]" Index="[ix_orders]"/>
                    </IndexScan></RelOp>
                    <RelOp NodeId="2" PhysicalOp="Clustered Index Seek"><IndexScan Lookup="1">
                        <Object Schema="[shop]" Table="[{lookup}]" Index="[pk]"/>
                    </IndexScan></RelOp>
                </NestedLoops>
            </RelOp></QueryPlan></StmtSimple>
        </Statements></Batch></BatchSequence></ShowPlanXML>"#
        );
        let mut plan = crate::analysis::mssql_plan_capture::parse(&xml).unwrap();
        if expected {
            use culprit_model::plan::NativePlanFacts;
            use culprit_portable_roster::BuiltinPlanExt;
            crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.raw = None);
            plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
            let mut facts = plan.mssql_facts().unwrap().clone();
            assert_eq!(facts.prefetched_lookups, [(0, 2)].into());
            facts.prefetched_lookups.insert(0, 1);
            assert!(facts.validate(plan.portable()).is_err());
            facts.prefetched_lookups.insert(0, 2);
            facts.rekey_nodes(&[(0, 7), (2, 9)].into()).unwrap();
            assert_eq!(facts.prefetched_lookups, [(7, 9)].into());
            facts.rekey_nodes(&[(7, 11)].into()).unwrap();
            assert!(facts.is_empty());
        }
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
        let rows = read_candidates(&snapshot);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1 == Some(ReadLockEvidence::Prefetch), expected, "{flag} {note} {lookup}");
        for versioned in [None, Some(false), Some(true)] {
            assert_eq!(
                rows[0].1.is_some_and(|proof| proof.retains_locks(versioned)),
                expected && versioned == Some(false),
                "{flag} {note} {lookup} {versioned:?}"
            );
        }
    }
}
