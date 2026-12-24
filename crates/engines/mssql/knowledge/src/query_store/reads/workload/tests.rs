use super::*;

fn agg(id: &str, ms: f64, cpu: f64, reads: f64, executions: f64) -> QueryAgg {
    QueryAgg {
        query_id: id.into(),
        identity: None,
        plans: vec![PlanAgg { plan_id: id.into(), total_ms: ms, cpu_ms: cpu, reads, executions, ..PlanAgg::default() }],
    }
}

fn plan(id: &str, ms: f64, first: &str, last: &str) -> PlanAgg {
    PlanAgg {
        plan_id: id.into(),
        total_ms: ms,
        executions: 1.0,
        first_seen: UtcInstant::parse(first).ok(),
        last_seen: UtcInstant::parse(last).ok(),
        ..PlanAgg::default()
    }
}

#[test]
fn temporary_space_usage_requires_measured_pages_for_every_native_plan() {
    let mut query = QueryAgg::default();
    assert!(query.temporary_space_usage().is_none());
    query.plans.push(PlanAgg { tempdb_pages: Some(0.0), ..Default::default() });
    assert!(matches!(
        query.temporary_space_usage(),
        Some(StatementTemporaryWork::SpaceUsage { usage_pages_total: 0.0, bytes_per_page: 8192, .. })
    ));
    query.plans.push(PlanAgg::default());
    assert!(query.temporary_space_usage().is_none(), "an unmeasured plan is not zero temporary work");
    query.plans[1].tempdb_pages = Some(12.5);
    assert!(matches!(
        query.temporary_space_usage(),
        Some(StatementTemporaryWork::SpaceUsage { usage_pages_total: 12.5, .. })
    ));
}

#[test]
fn the_plan_shown_is_the_one_still_in_use() {
    // The old plan ran most of the week; an index made SQL Server compile a new one, which has run since.
    let fixed = QueryAgg {
        query_id: "1".into(),
        identity: None,
        plans: vec![
            plan("old", 9_000.0, "2026-10-01T00:00:00Z", "2026-10-06T10:00:00Z"),
            plan("new", 100.0, "2026-10-06T10:05:00Z", "2026-10-07T09:00:00Z"),
        ],
    };
    assert_eq!(fixed.dominant_plan().map(|p| p.plan_id.as_str()), Some("old"));
    assert_eq!(fixed.current_plan().map(|p| p.plan_id.as_str()), Some("new"));
    // Plans that take turns (parameter sensitivity) are both in use: the heaviest leads.
    let turns = QueryAgg {
        query_id: "2".into(),
        identity: None,
        plans: vec![
            plan("a", 9_000.0, "2026-10-01T00:00:00Z", "2026-10-07T08:00:00Z"),
            plan("b", 100.0, "2026-10-02T00:00:00Z", "2026-10-07T09:00:00Z"),
        ],
    };
    assert_eq!(turns.current_plan().map(|p| p.plan_id.as_str()), Some("a"));
    // Without run times, the heaviest.
    let unknown = QueryAgg {
        query_id: "3".into(),
        identity: None,
        plans: vec![
            PlanAgg { plan_id: "x".into(), total_ms: 5.0, ..PlanAgg::default() },
            PlanAgg { plan_id: "y".into(), total_ms: 50.0, ..PlanAgg::default() },
        ],
    };
    assert_eq!(unknown.current_plan().map(|p| p.plan_id.as_str()), Some("y"));
    let stat = to_query_stat(&fixed, None, None, Vec::new(), culprit_mssql_portable::PROFILE.grammar());
    assert_eq!(stat.plan_id, None, "no plan attached, no plan id");
}

#[test]
fn the_plan_cache_answers_for_this_database_only() {
    assert!(
        crate::plan_cache::reads::cached_runtime::summary_sql()
            .contains(crate::plan_cache::reads::cached_statements::DATABASE_PREDICATE)
    );
}

#[test]
fn keeps_chatty_and_io_heavy_queries() {
    let mut all: Vec<QueryAgg> =
        (0..20).map(|i| agg(&format!("t{i}"), 1_000.0 - f64::from(i), 1.0, 1.0, 1.0)).collect();
    all.push(agg("chatty", 1.0, 1.0, 1.0, 1_000_000.0));
    all.push(agg("reader", 1.0, 1.0, 9e9, 1.0));
    let top = select_top(&all, 6);
    let ids: Vec<&str> = top.iter().map(|q| q.query_id.as_str()).collect();
    assert_eq!(ids.len(), 6);
    assert!(ids.contains(&"chatty"));
    assert!(ids.contains(&"reader"));
    assert_eq!(ids[0], "t0");
}

#[test]
fn splits_parameter_declarations() {
    let (p, sql) = split_parameters("(@P1 nvarchar(4000),@P2 int)SELECT 1 WHERE a = @P1");
    assert_eq!(p.as_deref(), Some("@P1 nvarchar(4000),@P2 int"));
    assert_eq!(sql, "SELECT 1 WHERE a = @P1");
    let (p, sql) = split_parameters("(SELECT 1) UNION (SELECT 2)");
    assert!(p.is_none());
    assert_eq!(sql, "(SELECT 1) UNION (SELECT 2)");
}

#[test]
fn statement_text_with_multibyte_characters_never_panics() {
    let wide = format!("({}é @P1 int)SELECT N'ünïcødé 🚀'", "x".repeat(198));
    let _ = split_parameters(&wide);
    let (p, sql) = split_parameters("(@P1 nvarchar(10))SELECT N'café 🚀' WHERE a = @P1");
    assert_eq!(p.as_deref(), Some("@P1 nvarchar(10)"));
    assert_eq!(sql, "SELECT N'café 🚀' WHERE a = @P1");
}

#[test]
fn pooled_stddev_spans_plans() {
    let q = QueryAgg {
        query_id: "1".into(),
        identity: None,
        plans: vec![
            PlanAgg { executions: 2.0, total_ms: 2.0, sum_sq_us: 2.0 * 1_000_000.0, ..PlanAgg::default() },
            PlanAgg { executions: 2.0, total_ms: 6.0, sum_sq_us: 2.0 * 9_000_000.0, ..PlanAgg::default() },
        ],
    };
    assert!((q.stddev_ms().unwrap() - 1.0).abs() < 1e-9);
}

const PLAN: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT 1" StatementSubTreeCost="0">
<QueryPlan><RelOp NodeId="0" PhysicalOp="Constant Scan" LogicalOp="Constant Scan"
EstimateRows="1" EstimatedTotalSubtreeCost="0"><ConstantScan /></RelOp></QueryPlan>
</StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

#[test]
fn cache_aggregates_cannot_acquire_a_query_store_identity_from_a_shape_or_representative_plan() {
    let query = QueryAgg {
        query_id: "0x0123456789ABCDEF".into(),
        identity: None,
        plans: vec![PlanAgg {
            plan_id: "0x0123456789ABCDEF".into(),
            executions: 2.0,
            total_ms: 4.0,
            ..Default::default()
        }],
    };
    let stat = to_query_stat(
        &query,
        None,
        Some(crate::plan_capture::parse(PLAN).unwrap()),
        Vec::new(),
        culprit_mssql_portable::PROFILE.grammar(),
    );
    assert!(stat.native_identity.is_none());
    assert!(stat.native_plan_identity.is_none());
    assert!(stat.plans[0].native_identity.is_none());
    assert_eq!(stat.executions, 2.0);
    assert_eq!(stat.total_time_ms, 4.0);
}
