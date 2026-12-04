use crate::plan_view::inputs::cheap_plan_runs;
use culprit_core::engine_ids;
use culprit_core::{
    EngineId, NodeKind, Plan, PlanKind, PlanNode, PlanNodeFacts, Properties, QueryStat, Snapshot,
    telemetry::MssqlIndexParentKind,
};
use culprit_plans::insights::*;

use super::mark_fixture_plans;
use crate::fixture_admission::{admit_plan, admit_snapshot};

fn mark_selected_plan(plan: &mut Plan, snapshot: &Snapshot) {
    let row = &snapshot.queries()[0];
    *plan = mark_report_plan_in(admit_plan(plan), admit_snapshot(snapshot), row).unwrap();
}

fn node(id: u32, op: &str, kind: NodeKind) -> PlanNode {
    PlanNode {
        facts: Default::default(),
        id,
        op: op.into(),
        kind,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: 1.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 1.0,
        self_cost: 1.0,
        act_time_ms: None,
        warnings: vec![],
        props: Properties::new(),
        children: vec![],
        runtime: None,
    }
}

fn plan(engine: EngineId, root: PlanNode) -> Plan {
    let mut p = Plan {
        facts: Default::default(),
        view: None,
        engine,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 0.0,
        root,
        warnings: vec![],
        index_hints: vec![],
        props: Properties::new(),
        raw: None,
        insights: None,
    };
    fn sum(n: &mut PlanNode) -> f64 {
        let children: f64 = n.children.iter_mut().map(sum).sum();
        n.subtree_cost = n.self_cost + children;
        n.subtree_cost
    }
    p.total_cost = sum(&mut p.root);
    p
}

fn filtered_scan(id: u32, op: &str, table: &str, predicate: &str) -> PlanNode {
    let mut n = node(id, op, NodeKind::Scan);
    n.object = Some(table.into());
    n.predicate = Some(predicate.into());
    n.rows_read = Some(100_000.0);
    n.act_rows = Some(10.0);
    n.act_executions = Some(1.0);
    n.self_cost = 900.0;
    n
}

#[test]
fn timescale_chunk_advice_targets_the_hypertable_with_native_ddl() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let table = &mut snapshot.tables[0];
    let owner = table.qualified();
    table.kind = Some("hypertable".into());
    table.storage = Some(culprit_core::TableStorage {
        hypertable: Some(culprit_core::signals::HypertableStorage {
            chunk_details: Some(vec![culprit_core::signals::HypertableChunk {
                schema: "_timescaledb_internal".into(),
                name: "_hyper_1_1_chunk".into(),
                rows: Some(100000.0),
                total_bytes: None,
                compressed: false,
            }]),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut scan = node(1, "Seq Scan", NodeKind::Scan);
    scan.object = Some("_timescaledb_internal._hyper_1_1_chunk".into());
    scan.predicate = Some("device_id = 42".into());
    scan.est_rows = 100.0;
    scan.act_rows = Some(100.0);
    scan.act_executions = Some(1.0);
    scan.rows_read = Some(100000.0);
    scan.self_cost = 100.0;
    let mut p = plan(engine_ids::POSTGRES, scan);
    p.kind = PlanKind::Actual;
    mark_selected_plan(&mut p, &snapshot);
    assert_eq!(p.root.facts().partition_parent.as_deref(), Some(owner.as_str()));
    assert_eq!(p.root.facts().table_kind.as_deref(), Some("timescale-chunk"));
    let found = culprit_plans::insights::insights_in(culprit_plans::insights::PlanInput::Resolved(
        crate::fixture_admission::admit_plan(&p),
    ));
    let advice = found.iter().find(|i| i.rule == "scan-filter").expect("selective chunk scan is actionable");
    let sql = advice.fix_sql.as_ref().expect("known chunk owner can be indexed");
    assert!(sql.contains("transaction_per_chunk") && !sql.contains("CONCURRENTLY"), "{sql}");
    assert!(!sql.contains("_timescaledb_internal"), "{sql}");
    assert!(advice.title.contains(&owner), "{}", advice.title);
    snapshot.tables[0].storage.as_mut().unwrap().hypertable.as_mut().unwrap().chunk_details = None;
    mark_selected_plan(&mut p, &snapshot);
    assert!(
        !culprit_plans::insights::insights_in(culprit_plans::insights::PlanInput::Resolved(
            crate::fixture_admission::admit_plan(&p)
        ))
        .iter()
        .any(|i| i.fix_sql.is_some()),
        "an unknown managed chunk must not receive DDL"
    );
}

#[test]
fn separately_opened_plans_receive_the_same_catalog_facts_as_snapshot_plans() {
    for engine in [engine_ids::MSSQL, engine_ids::MYSQL] {
        let catalog: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut snapshot = if engine == engine_ids::MYSQL {
            let mut mysql: Snapshot =
                serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
            mysql.tables = catalog.tables;
            mysql.indexes = catalog.indexes;
            mysql.columns = catalog.columns;
            mysql
        } else {
            catalog
        };
        let index = snapshot
            .indexes
            .iter_mut()
            .find(|i| i.table == "orders" && i.columns.first().is_some_and(|c| c == "status"))
            .unwrap();
        index.kind = "BTREE".into();
        let index_name = index.name.clone();
        snapshot.columns.iter_mut().find(|c| c.table == "orders" && c.name == "status").unwrap().data_type =
            "nvarchar(64)".into();
        let mut root = node(400, "Index Scan", NodeKind::Scan);
        root.object = Some("shop.orders".into());
        root.index = Some(index_name.clone());
        root.predicate = Some("CONVERT_IMPLICIT(nvarchar(64),[shop].[orders].[status],0)=[@p1]".into());
        root.facts_mut().possible_index_names = vec![index_name];
        let mut standalone = plan(engine.clone(), root);
        standalone.statement = Some("SELECT status FROM shop.orders WHERE status = @p1".into());
        let w = snapshot.workload.as_mut().unwrap();
        w.queries.truncate(1);
        w.queries[0].text = standalone.statement.clone().unwrap();
        w.queries[0].last_seen = None;
        w.queries[0].plan = Some(standalone.clone());
        mark_selected_plan(&mut standalone, &snapshot);
        mark_fixture_plans(&mut snapshot, mark_snapshot_in);
        mark_fixture_plans(&mut snapshot, mark_snapshot_keys_in);
        mark_snapshot_index_kinds(&mut snapshot);
        let captured = snapshot.queries()[0].plan.as_ref().unwrap();
        assert_eq!(standalone.root.facts(), captured.root.facts());
        assert_eq!(standalone.facts(), captured.facts());
        assert_eq!(standalone.root.facts().index_method.as_deref(), Some("btree"));
        if engine == engine_ids::MSSQL {
            assert!(!standalone.facts().changed_columns.is_empty());
        } else {
            assert!(standalone.root.facts().possible_index_columns.is_some());
        }
    }
}

#[test]
fn native_costs_remain_uncalibrated_while_logical_catalog_rows_explain_scans() {
    let mut snapshot: culprit_core::Snapshot =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    mark_fixture_plans(&mut snapshot, mark_snapshot_in);
    let query = snapshot.queries().iter().find(|query| query.text.contains("WHERE customer_id")).unwrap();
    let plan = query.plan.as_ref().unwrap();
    let scan = plan.nodes().into_iter().find(|node| node.kind == NodeKind::Scan).unwrap();
    assert_eq!(scan.table_rows, Some(20_000.0));
    assert_eq!(
        culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(plan))
            .estimated_work_threshold(),
        None
    );
    assert!(!culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(plan)).does_real_work());
    assert_eq!(cheap_plan_runs(plan, Some(query)), CheapPlanRuns::Unmeasured);
    assert!(
        culprit_plans::insights::insights_in(culprit_plans::insights::PlanInput::Resolved(
            crate::fixture_admission::admit_plan(plan)
        ))
        .iter()
        .any(|item| item.rule == "scan-filter" && item.nodes.contains(&scan.id))
    );
    assert!(!culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(plan)).states_shares());
}

// A scan under a TOP that stops at its first row is different from reading a whole table on every run.
#[test]
fn a_cheap_plans_runs_say_why_they_are_not_cheap() {
    let mut seek = node(1, "Index Seek", NodeKind::Seek);
    seek.self_cost = 0.0033;
    let p = plan(engine_ids::MSSQL, seek);
    let mut q: culprit_core::model::QueryStat = serde_json::from_value(serde_json::json!({
        "id": "36649", "query_hash": null, "text": "SELECT id FROM app.sessions WHERE tenant_id = @p0",
        "parameters": null, "object_name": null, "executions": 2026.0, "total_time_ms": 2026.0, "mean_time_ms": 1.0,
        "max_time_ms": null, "stddev_time_ms": null, "cpu_time_ms": null, "rows": 2026.0,
        "logical_reads": 2026.0 * 750.0, "physical_reads": null, "temporary_work": null, "first_seen": null,
        "last_seen": null, "plans": [], "plan": null, "waits": []
    }))
    .unwrap();
    assert!(matches!(cheap_plan_runs(&p, Some(&q)), CheapPlanRuns::MoreReads { .. }));
    q.logical_reads = Some(2026.0 * 4.0);
    assert_eq!(cheap_plan_runs(&p, Some(&q)), CheapPlanRuns::Cheap);
    let mut variants = q.clone();
    variants.plans = serde_json::from_value(serde_json::json!([
        { "id": "fast", "executions": 2000.0, "total_time_ms": 2000.0, "mean_time_ms": 1.0, "logical_reads": 4000.0, "is_forced": false },
        { "id": "slow", "executions": 26.0, "total_time_ms": 520.0, "mean_time_ms": 20.0, "logical_reads": 520.0, "is_forced": false }
    ])).unwrap();
    variants.plan_id = Some("slow".into());
    assert_eq!(
        cheap_plan_runs(&p, Some(&variants)),
        CheapPlanRuns::Slow(20.0),
        "the slow plan isn't hidden by the statement's average"
    );
    variants.plans[1].logical_reads = Some(26.0 * 322.0);
    assert_eq!(cheap_plan_runs(&p, Some(&variants)), CheapPlanRuns::MoreReads { reads: 322.0 });
    variants.plan_id = Some("fast".into());
    assert!(
        !matches!(cheap_plan_runs(&p, Some(&variants)), CheapPlanRuns::MoreReads { .. } | CheapPlanRuns::Slow(_)),
        "the fast plan doesn't inherit the other plan's reading"
    );
    let mut scan = node(1, "Index Scan", NodeKind::Scan);
    scan.object = Some("app.work_items".into());
    scan.table_rows = Some(12_621.0);
    scan.rows_read = Some(1.0);
    scan.self_cost = 0.0033;
    assert!(!scan.reads_table_whole(), "a scan under a TOP that stops at its first row");
    scan.rows_read = Some(12_621.0);
    assert!(scan.reads_table_whole());
    let p = plan(engine_ids::MSSQL, scan.clone());
    assert_eq!(cheap_plan_runs(&p, Some(&q)), CheapPlanRuns::ScansTable(1));
    let policy = admit_plan(&p);
    assert!(!runs_cheaply_in(PlanInput::Resolved(policy), &q, policy.policy().read_unit()));
    // A whole read that can't weigh on a run is no reason: all 13 rows of a small table, or the catalog's rows, are
    // read as if the scan weren't there (cheap runs are cheap, slow ones slow). The runs aren't "cheap" to heavy-query
    // all the same: what the scan reads grows with its table.
    let mut small = scan.clone();
    small.table_rows = Some(13.0);
    small.rows_read = Some(13.0);
    let p = plan(engine_ids::MSSQL, small.clone());
    assert!(!culprit_plans::insights::whole_read_matters_in(
        culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(&p)),
        &p.root
    ));
    assert_eq!(cheap_plan_runs(&p, Some(&q)), CheapPlanRuns::Cheap);
    let policy = admit_plan(&p);
    assert!(!runs_cheaply_in(PlanInput::Resolved(policy), &q, policy.policy().read_unit()));
    let mut slow = q.clone();
    slow.total_time_ms = 2026.0 * 25.0;
    slow.mean_time_ms = 25.0;
    assert_eq!(cheap_plan_runs(&p, Some(&slow)), CheapPlanRuns::Slow(25.0));
    for catalog in ["sys.filetable_updates_2105058535", "pg_catalog.pg_database", "[sys].[objects]"] {
        let mut read = scan.clone();
        read.object = Some(catalog.into());
        read.table_rows = Some(50_000.0);
        read.rows_read = Some(50_000.0);
        let p = plan(engine_ids::POSTGRES, read);
        assert!(
            !culprit_plans::insights::whole_read_matters_in(
                culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(&p)),
                &p.root
            ),
            "{catalog}"
        );
        assert_eq!(cheap_plan_runs(&p, Some(&q)), CheapPlanRuns::Cheap, "{catalog}");
    }
    // A small table read whole once for each of a loop's rows reads many rows on a run: that can matter.
    small.est_executions = 1_000.0;
    small.rows_read = Some(13_000.0);
    let p = plan(engine_ids::MSSQL, small);
    assert!(culprit_plans::insights::whole_read_matters_in(
        culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(&p)),
        &p.root
    ));
    // Of unknown size, a whole read isn't said to matter either.
    let mut unknown = scan;
    (unknown.table_rows, unknown.rows_read) = (None, None);
    let p = plan(engine_ids::MSSQL, unknown);
    assert!(!culprit_plans::insights::whole_read_matters_in(
        culprit_plans::insights::PlanInput::Resolved(crate::fixture_admission::admit_plan(&p)),
        &p.root
    ));
    assert_eq!(cheap_plan_runs(&p, None), CheapPlanRuns::Cheap);
}

#[test]
fn index_methods_require_one_catalog_identity_and_stale_marks_are_withdrawn() {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut index = s.indexes[0].clone();
    index.schema = "public".into();
    index.table = "events".into();
    index.name = "same_name".into();
    index.kind = "brin".into();
    let mut other = index.clone();
    other.schema = "archive".into();
    other.kind = "btree".into();
    s.indexes = vec![index, other];
    let mut root = catalog_scan();
    root.op = "Bitmap Heap Scan".into();
    root.object = Some("public.events".into());
    let mut child = catalog_scan();
    child.op = "Bitmap Index Scan".into();
    child.kind = NodeKind::Seek;
    child.object = None;
    child.index = Some("same_name".into());
    root.children = vec![child];
    s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap().root = root;
    culprit_plans::insights::mark_snapshot_index_kinds(&mut s);
    assert!(s.queries()[0].plan.as_ref().unwrap().root.children[0].reads_brin());
    s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap().root.object = None;
    culprit_plans::insights::mark_snapshot_index_kinds(&mut s);
    let child = &s.queries()[0].plan.as_ref().unwrap().root.children[0];
    assert_eq!(child.facts().index_method, None);
    assert!(!child.props.contains_key(culprit_core::plan::INDEX_KIND));
    s.indexes.clear();
    culprit_plans::insights::mark_snapshot_index_kinds(&mut s);
    assert_eq!(s.queries()[0].plan.as_ref().unwrap().root.children[0].facts().index_method, None);
}

#[test]
fn candidate_index_columns_are_qualified_and_refresh_removes_obsolete_evidence() {
    let s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let mut index = s.indexes[0].clone();
    index.schema = "shop".into();
    index.table = "orders".into();
    index.name = "same_name".into();
    index.columns = vec!["wanted".into()];
    let mut other = index.clone();
    other.schema = "archive".into();
    other.columns = vec!["unrelated".into()];
    let mut p = super::fixture_plan();
    p.kind = PlanKind::Actual;
    p.facts = Default::default();
    p.props.clear();
    p.root = catalog_scan();
    p.root.act_rows = Some(10.0);
    p.root.act_executions = Some(1.0);
    p.root.act_time_ms = Some(20.0);
    p.engine = engine_ids::MYSQL;
    p.root.object = Some("shop.orders".into());
    p.root.facts = PlanNodeFacts { possible_index_names: vec!["same_name".into()], ..Default::default() };
    culprit_plans::insights::mark_possible_keys(&mut p, &[index.clone(), other.clone()]);
    assert_eq!(p.root.facts().possible_index_columns.as_ref().unwrap()[0].columns, vec!["wanted"]);
    p.root.object = Some("orders".into());
    culprit_plans::insights::mark_possible_keys(&mut p, &[index, other]);
    assert_eq!(p.root.facts().possible_index_columns, None);
    assert!(!p.root.props.contains_key("possible_keys_columns"));
    culprit_plans::insights::mark_possible_keys(&mut p, &[]);
    assert_eq!(p.root.facts().possible_index_columns, None);
}

fn catalog_scan() -> PlanNode {
    let mut n = super::fixture_plan().root;
    n.kind = NodeKind::Scan;
    n.op = "Table Scan".into();
    n.object = Some("shop.orders".into());
    n.act_rows = None;
    n.act_executions = None;
    n.act_time_ms = None;
    n.runtime = None;
    n.est_rows = 10.0;
    n.est_executions = 1.0;
    n.rows_read = Some(100.0);
    n.table_rows = Some(1000.0);
    n.children.clear();
    n.props.clear();
    n.facts = PlanNodeFacts::default();
    n
}

fn share_plan(engine: EngineId, cost: f64) -> Plan {
    let mut plan = culprit_plans::postgres::parse(
        r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"items","Plan Rows":1,"Total Cost":1}}]"#,
        PlanKind::Estimated,
        None,
    )
    .unwrap();
    plan.engine = engine;
    plan.total_cost = cost;
    plan.root.subtree_cost = cost;
    plan.root.self_cost = cost;
    plan.root.kind = NodeKind::Seek;
    plan.root.op = "Index Seek".into();
    plan.root.table_rows = None;
    plan.root.est_rows = 1.0;
    plan.root.est_executions = 1.0;
    plan
}

fn query() -> QueryStat {
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut query = snapshot.queries()[0].clone();
    query.plans.clear();
    query.plan_id = None;
    query.plan_history = None;
    query.plan = None;
    query.text = "SELECT id FROM items".into();
    query.executions = 1.0;
    query.total_time_ms = 1.0;
    query.mean_time_ms = 1.0;
    query.max_time_ms = None;
    query.rows = Some(1.0);
    query.rows_affected = None;
    query.logical_reads = Some(1.0);
    query
}

fn slow_query(runs: f64, total: f64, mean: f64, maximum: Option<f64>) -> QueryStat {
    let mut query = query();
    query.executions = runs;
    query.total_time_ms = total;
    query.mean_time_ms = mean;
    query.max_time_ms = maximum;
    query.rows = Some(runs);
    query.logical_reads = Some(runs);
    query
}

#[test]
fn measured_read_units_follow_existing_native_metric_facts_and_keep_current_english() {
    culprit_core::i18n::scope("en", || {
        let mut query = query();
        query.logical_reads = Some(200.0);
        for (engine, unit) in
            [(engine_ids::MSSQL, "pages"), (engine_ids::POSTGRES, "pages"), (engine_ids::MYSQL, "rows examined")]
        {
            let plan = share_plan(engine, 0.01);
            assert_eq!(
                crate::plan_view::inputs::with_plan(&plan, Some(&query), culprit_plans::export::shares_note_in)
                    .unwrap(),
                format!(
                    "Its runs read 200 {unit} a run; the plan's estimated cost is too small to say where that reading happens, so no share of it is put on one step."
                )
            );
        }
    });
}

#[test]
fn selected_completed_plan_timing_does_not_borrow_overall_or_unselected_variant_means() {
    culprit_core::i18n::scope("en", || {
        let plan = share_plan(engine_ids::MSSQL, 0.01);
        let mut query = slow_query(100.0, 100000.0, 1000.0, Some(90000.0));
        query.plan_id = Some("selected".into());
        query.plans = vec![
            serde_json::from_value(serde_json::json!({
                "id":"selected", "executions":1.0,"total_time_ms":2000.0,"mean_time_ms":2000.0,"logical_reads":1.0
            }))
            .unwrap(),
        ];
        assert_eq!(
            crate::plan_view::inputs::with_plan(&plan, Some(&query), culprit_plans::export::shares_note_in).unwrap(),
            "The plan is estimated to be cheap, yet its one run took 2.0 s: the time isn't in what it costs, so no share of its cost is put on one step."
        );
        let mut other = query.plans[0].clone();
        other.id = "other".into();
        query.plans.push(other);
        query.plan_id = None;
        assert_eq!(
            crate::plan_view::inputs::with_plan(&plan, Some(&query), culprit_plans::export::shares_note_in).unwrap(),
            "The plan as a whole is cheap, so no share of its cost is put on one step."
        );
    });
}

#[test]
fn current_catalog_enrichment_never_promotes_or_rewrites_original_native_parent_kind() {
    let mut original =
        plan(engine_ids::MSSQL, filtered_scan(1, "Clustered Index Scan", "dbo.Revenue", "customer_id = 42"));
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.tables.truncate(1);
    snapshot.tables[0].schema = "dbo".into();
    snapshot.tables[0].name = "Revenue".into();
    mark_selected_plan(&mut original, &snapshot);
    assert_eq!(
        original.root.facts().mssql_index_parent_kind,
        None,
        "a current table is not original native object-kind proof"
    );
    original.root.facts_mut().mssql_index_parent_kind = Some(MssqlIndexParentKind::IndexedView);
    mark_selected_plan(&mut original, &snapshot);
    assert_eq!(original.root.facts().mssql_index_parent_kind, Some(MssqlIndexParentKind::IndexedView));
    assert!(
        !culprit_plans::insights::insights_in(culprit_plans::insights::PlanInput::Resolved(
            crate::fixture_admission::admit_plan(&original)
        ))
        .iter()
        .any(|item| item.area == InsightArea::Index)
    );
}
