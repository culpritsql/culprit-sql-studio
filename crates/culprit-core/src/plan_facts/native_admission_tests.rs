use crate::SnapshotDraft as Snapshot;
use culprit_model::plan::facts::{
    PlanChangedColumn, PlanFacts, PlanIndexColumns, PlanNodeFacts, PlanParameter, PlanParameterComparison,
    PlanParameterContext, PlanParameterUse, PlanParameterUseKind, PlanParameterValueState, PlanParentRelationship,
    PlanSampleSource,
};
use culprit_model::{EngineId, EngineOwners, Roster, ValueAdmissionError};
use culprit_portable_roster::BuiltinPlan as Plan;

const MSSQL: &str = include_str!("../../../../fixtures/mssql-demo.json");
const MYSQL: &str = include_str!("../../../../fixtures/mysql-demo.json");
const POSTGRES: &str = include_str!("../../../../fixtures/postgres-demo.json");
const SQLITE: &str = include_str!("../../../../fixtures/sqlite-demo.json");
const YUGABYTE: &str = include_str!("../../../../fixtures/yugabyte-demo.json");

macro_rules! isolated_fields {
    ($record:ident { $($field:ident: $value:expr),+ $(,)? }) => {
        [$(
            (stringify!($field), $record { $field: $value, ..$record::default() }),
        )+]
    };
}

fn roster(engine: EngineId) -> Roster {
    culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap()
}

pub(super) fn assert_producer(name: &str, owner: EngineId, set: impl FnOnce(&mut culprit_model::plan::PortablePlan)) {
    let other = if owner == culprit_portable_roster::engine_ids::SQLITE {
        culprit_portable_roster::engine_ids::MYSQL
    } else {
        culprit_portable_roster::engine_ids::SQLITE
    };
    let mut portable = crate::test_support::plan_fixture(other.clone());
    set(&mut portable);
    let excluding = roster(other);
    let claims = culprit_model::OwnerVisitor::collect(&PlanClaims(&portable)).unwrap();
    assert_eq!(
        culprit_model::roster::admit_claims(claims, |id| excluding.resolve(id).map(|_| ())),
        Err(ValueAdmissionError::Refused(excluding.resolve(&owner).unwrap_err())),
        "{name}"
    );
    assert!(Plan::new(portable.clone()).is_err(), "{name}");
    portable.engine = owner.clone();
    let plan = Plan::new(portable).unwrap();
    assert_eq!(roster(owner).admit_value(&plan), Ok(()), "{name}");
}

// Probe a producer's claim independently of the checked constructor's structural refusal.
struct PlanClaims<'a>(&'a culprit_model::plan::PortablePlan);

impl EngineOwners<EngineId> for PlanClaims<'_> {
    fn visit_engine_owners(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        use culprit_model::plan::NativePlanFacts;
        visitor.in_owner(Some(self.0.engine.clone()), |visitor| {
            culprit_portable_roster::AnyNativePlan::claim_portable_owners(self.0, visitor)
        })
    }
}

fn samples() -> Vec<Plan> {
    serde_json::from_str::<Vec<culprit_portable_roster::PlanSample>>(include_str!(
        "../../../../fixtures/plan-samples.json"
    ))
    .unwrap()
    .into_iter()
    .flat_map(|sample| sample.plans)
    .collect()
}

fn snapshot_plans(snapshot: &Snapshot) -> impl Iterator<Item = &Plan> {
    snapshot.queries().iter().flat_map(|query| {
        query.plan.iter().chain(query.plan_history.iter().filter_map(|history| history.captured_plan.as_ref()))
    })
}

fn sqlite_plan() -> Plan {
    Plan::new(crate::test_support::plan_fixture(culprit_portable_roster::engine_ids::SQLITE)).unwrap()
}

#[test]
fn saved_plan_fixtures_admit_under_their_own_owner_unchanged() {
    let mut plans = samples();
    for source in [MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE] {
        let snapshot: Snapshot = serde_json::from_str(source).unwrap();
        plans.extend(snapshot_plans(&snapshot).cloned());
    }
    assert!(plans.len() > 16);
    for plan in plans {
        let bytes = serde_json::to_vec(&plan).unwrap();
        assert!(crate::engines::PlanView::resolve(&plan, &roster(plan.engine.clone())).is_ok(), "{:?}", plan.engine);
        assert_eq!(serde_json::to_vec(&plan).unwrap(), bytes);
    }
}

#[test]
fn postgres_trigger_sample_keeps_its_portable_grant_size_and_summary() {
    let samples: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../../fixtures/plan-view.sample.json")).unwrap();
    let saved = &samples.iter().find(|sample| sample["name"] == "triggers").unwrap()["plan"];
    let plan: Plan = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(plan.engine.clone(), culprit_portable_roster::engine_ids::POSTGRES);
    assert_eq!(plan.facts.memory_granted_kb, Some(1024.0));
    for roster in [roster(culprit_portable_roster::engine_ids::POSTGRES), culprit_portable_roster::builtin_roster()] {
        let view = crate::engines::PlanView::resolve(&plan, &roster).unwrap();
        let summary = culprit_model::actual::actual_summary_in(view).unwrap();
        assert_eq!(serde_json::to_value(summary).unwrap(), saved["view"]["actual"]);
    }
}

#[test]
fn native_plan_records_claim_their_producer_in_the_composed_plan() {
    let plans = samples();
    let nodes: Vec<_> = plans.iter().flat_map(Plan::nodes).collect();
    let conversion = plans.iter().flat_map(|plan| &plan.facts.conversions).next().unwrap();
    let mode = nodes.iter().find_map(|node| node.facts.estimated_execution_mode.as_ref()).unwrap();
    let rows = nodes.iter().find_map(|node| node.facts.access_rows.as_ref()).unwrap();
    let yugabyte: Snapshot = serde_json::from_str(YUGABYTE).unwrap();
    let (index, docdb) = yugabyte
        .indexes
        .iter()
        .find_map(|index| Some((index, index.own::<culprit_yugabyte_knowledge::catalog_scan::DocdbIndex>()?)))
        .unwrap();
    let hash_columns = PlanIndexColumns {
        name: index.name.clone(),
        columns: index.key_names().into_iter().map(str::to_string).collect(),
        hash_columns: Some(docdb.hash_columns.clone()),
    };
    let mssql: Snapshot = serde_json::from_str(MSSQL).unwrap();
    let hint =
        mssql.queries().iter().filter_map(|query| query.plan.as_ref()).flat_map(|p| &p.index_hints).next().unwrap();
    let mysql: Snapshot = serde_json::from_str(MYSQL).unwrap();
    let temporary_table = mysql
        .queries()
        .iter()
        .filter_map(|query| query.plan.as_ref())
        .flat_map(Plan::nodes)
        .find_map(|node| node.facts.temporary_table)
        .unwrap();
    let sqlite: Snapshot = serde_json::from_str(SQLITE).unwrap();
    let automatic_index = sqlite
        .queries()
        .iter()
        .filter_map(|query| query.plan.as_ref())
        .flat_map(Plan::nodes)
        .find_map(|node| node.facts.automatic_index.as_ref())
        .unwrap();
    let warning = culprit_model::plan::PlanWarning::MissingStatistics;
    let grant = culprit_model::plan::PlanWarning::MemoryGrant;
    let sample_source = PlanSampleSource::Digest;
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
    assert_producer("conversion", mssql.clone(), |plan| plan.facts.conversions.push(conversion.clone()));
    assert_producer("estimated execution mode", mssql.clone(), |plan| {
        plan.root.facts.estimated_execution_mode = Some(mode.clone())
    });
    assert_producer("access rows", mssql.clone(), |plan| plan.root.facts.access_rows = Some(*rows));
    assert_producer("index hint", mssql.clone(), |plan| plan.index_hints.push(hint.clone()));
    for (name, warning) in [("missing statistics", warning), ("memory grant warning", grant)] {
        assert_producer(name, mssql.clone(), |plan| plan.warnings.push(warning));
        assert_producer(name, mssql.clone(), |plan| plan.root.warnings.push(warning));
    }
    for hash_columns in
        [hash_columns, PlanIndexColumns { name: "index".into(), columns: Vec::new(), hash_columns: Some(Vec::new()) }]
    {
        assert_producer("DocDB hash columns", culprit_portable_roster::engine_ids::YUGABYTE, |plan| {
            plan.root.facts.table_indexes = Some(vec![hash_columns])
        });
    }
    for owner in [culprit_portable_roster::engine_ids::MYSQL, culprit_portable_roster::engine_ids::SQLITE] {
        let mut portable = crate::test_support::plan_fixture(owner.clone());
        portable.root.facts.temporary_table = Some(temporary_table);
        let plan = Plan::new(portable).unwrap();
        assert_eq!(roster(owner).admit_value(&plan), Ok(()));
    }
    let mut portable = crate::test_support::plan_fixture(culprit_portable_roster::engine_ids::POSTGRES);
    portable.root.facts.temporary_table = Some(temporary_table);
    assert_eq!(
        culprit_portable_roster::builtin_roster().admit_value(&PlanClaims(&portable)),
        Err(ValueAdmissionError::InvalidValue)
    );
    assert!(Plan::new(portable).is_err());
    assert_producer("sample source", culprit_portable_roster::engine_ids::MYSQL, |plan| {
        plan.facts.sample_source = Some(sample_source)
    });
    assert_producer("automatic index", culprit_portable_roster::engine_ids::SQLITE, |plan| {
        plan.root.facts.automatic_index = Some(automatic_index.clone())
    });
    assert!(culprit_portable_roster::builtin_subset(&[]).unwrap().admit_value(&conversion.issue).is_ok());
}

#[test]
fn each_showplan_annotation_is_sufficient_to_claim_sql_server() {
    let plans = samples();
    let conversion = plans.iter().flat_map(|plan| &plan.facts.conversions).next().unwrap().clone();
    let query_hash = plans.iter().find_map(|plan| plan.facts.query_hash.clone()).unwrap();
    // The catalog annotates these independently of the parser's warning list.
    let column = PlanChangedColumn {
        catalog: None,
        schema: Some(culprit_model::SqlIdent::new("dbo").unwrap()),
        table: culprit_model::SqlIdent::new("orders").unwrap(),
        column: culprit_model::SqlIdent::new("customer_id").unwrap(),
        data_type: "int".into(),
    };
    let cases = [
        ("plan conversion", PlanFacts { conversions: vec![conversion.clone()], ..PlanFacts::default() }),
        ("changed column", PlanFacts { changed_columns: vec![column], ..PlanFacts::default() }),
        ("query hash", PlanFacts { query_hash: Some(query_hash), ..PlanFacts::default() }),
        (
            "statistics maintenance",
            PlanFacts { statistics_maintenance: Some("UPDATE STATISTICS".into()), ..PlanFacts::default() },
        ),
    ];
    for (name, facts) in cases {
        assert_producer(name, culprit_portable_roster::engine_ids::MSSQL, |plan| plan.facts = facts);
    }
    for (name, facts) in [
        ("operator conversion", PlanNodeFacts { conversions: vec![conversion], ..PlanNodeFacts::default() }),
        (
            "columns without statistics",
            PlanNodeFacts { columns_without_statistics: vec!["customer_id".into()], ..PlanNodeFacts::default() },
        ),
    ] {
        assert_producer(name, culprit_portable_roster::engine_ids::MSSQL, |plan| plan.root.facts = facts);
    }
}

#[test]
fn captured_statement_hints_need_their_showplan_owner_and_corroborating_plan() {
    let owner = culprit_portable_roster::engine_ids::MSSQL;
    let hints = culprit_model::plan::PlanStatementHints { maxdop_one: true, forced_loop_join: false };
    assert_producer("statement hints", owner.clone(), |plan| {
        plan.statement = Some("SELECT * FROM orders …".into());
        plan.facts.parallelism_blocker = Some("MaxDOPSetToOne".into());
        plan.facts.statement_hints = Some(hints);
    });
    let mut invalid = crate::test_support::plan_fixture(owner);
    invalid.facts.statement_hints = Some(hints);
    invalid.statement = Some("SELECT * FROM orders …".into());
    assert!(Plan::new(invalid.clone()).is_err(), "a hint cannot supply a missing native blocker");
    invalid.facts.parallelism_blocker = Some("MaxDOPSetToOne".into());
    invalid.statement = Some("SELECT ? -- …".into());
    assert!(Plan::new(invalid.clone()).is_err(), "a comment cannot masquerade as a recorded cut");
    invalid.statement = Some("SELECT * FROM orders OPTION (MAXDOP 2)".into());
    assert!(Plan::new(invalid).is_err(), "a typed hint cannot override the recorded statement");
}

#[test]
fn each_native_option_is_sufficient_to_claim_its_format_owner() {
    let empty = culprit_portable_roster::builtin_subset(&[]).unwrap();
    assert_eq!(empty.admit_value(&PlanFacts::default()), Ok(()));
    assert_eq!(empty.admit_value(&PlanNodeFacts::default()), Ok(()));

    for (field, facts) in isolated_fields!(PlanFacts {
        cardinality_estimator: Some(150),
        cost_threshold_for_parallelism: Some(0.0),
        server_maxdop: Some(0),
        database_maxdop: Some(0),
        parallelism_blocker: Some("MaxDOPSetToOne".into()),
        optimization_early_abort: Some("GoodEnoughPlanFound".into()),
        compiled_parameters: Some("@p".into()),
        memory_grant_warning: Some("Excessive Grant".into()),
    }) {
        assert_producer(field, culprit_portable_roster::engine_ids::MSSQL, |plan| plan.facts = facts);
    }
    for (field, facts) in isolated_fields!(PlanNodeFacts {
        serial_execution_count: Some("1".into()),
        hash_build_input: Some(1),
        parallel_operator: Some(false),
        estimated_cpu_share: Some(0.0),
        estimated_rows_without_goal: Some(0.0),
        exchange_spill: Some(true),
        many_to_many: Some(false),
        functions_in_seek_only: Some(false),
        user_functions: vec!["dbo.tax".into()],
    }) {
        assert_producer(field, culprit_portable_roster::engine_ids::MSSQL, |plan| plan.root.facts = facts);
    }
    for (field, facts) in isolated_fields!(PlanNodeFacts {
        filesort: Some(false),
        estimated_filtered_percent: Some(0.0),
        sort_merge_passes: Some(0),
        join_buffer: Some("hash join".into()),
        join_buffer_join_type: Some("BNL".into()),
        dependent: Some(false),
        cacheable: Some(false),
        expression_cache: true,
        used_key_parts: vec!["tenant_id".into()],
        possible_index_names: vec!["ix_orders_tenant".into()],
    }) {
        assert_producer(field, culprit_portable_roster::engine_ids::MYSQL, |plan| plan.root.facts = facts);
    }
    for (field, facts) in isolated_fields!(PlanNodeFacts {
        heap_fetches: Some(0.0),
        lossy_heap_blocks: Some(0.0),
        exact_heap_blocks: Some(0.0),
    }) {
        assert_producer(field, culprit_portable_roster::engine_ids::POSTGRES, |plan| plan.root.facts = facts);
    }
}

#[test]
fn normalized_measurements_and_operator_shape_claim_no_owner() {
    let empty = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let statement = PlanFacts {
        compile_ms: Some(0.0),
        compile_cpu_ms: Some(0.0),
        compile_memory_kb: Some(0.0),
        memory_desired_kb: Some(0.0),
        memory_desired_is_partial: true,
        memory_requested_kb: Some(0.0),
        memory_granted_kb: Some(0.0),
        memory_max_used_kb: Some(0.0),
        memory_grant_wait_ms: Some(0.0),
        udf_elapsed_ms: Some(0.0),
        udf_cpu_ms: Some(0.0),
        degree_of_parallelism: Some(0),
        used_threads: Some(0),
        sample_limit_rows: Some(0.0),
        ..PlanFacts::default()
    };
    let operator = PlanNodeFacts {
        inner_join: Some(false),
        parallel_threads: Some(0),
        output_columns: Some(vec![]),
        rows_produced_per_join: Some(0.0),
        ..PlanNodeFacts::default()
    };
    assert_eq!(empty.admit_value(&statement), Ok(()));
    assert_eq!(empty.admit_value(&operator), Ok(()));
}

#[test]
fn shared_postgres_format_requires_a_compatible_plan_even_for_zero_and_false() {
    let postgres: Snapshot = serde_json::from_str(POSTGRES).unwrap();
    let aggregate_strategy =
        snapshot_plans(&postgres).flat_map(Plan::nodes).find_map(|node| node.facts.aggregate_strategy.clone()).unwrap();
    let trigger = culprit_model::actual::TriggerTiming {
        name: "audit".into(),
        relation: Some("orders".into()),
        time_ms: 0.0,
        calls: Some(0.0),
    };
    let yugabyte: Snapshot = serde_json::from_str(YUGABYTE).unwrap();
    let join_filter =
        snapshot_plans(&yugabyte).flat_map(Plan::nodes).find_map(|node| node.facts.join_filter.clone()).unwrap();
    let neutral = Plan::new(crate::test_support::plan_fixture(culprit_portable_roster::engine_ids::MSSQL)).unwrap();
    let sql_server = roster(culprit_portable_roster::engine_ids::MSSQL);
    assert_eq!(sql_server.admit_value(&neutral), Ok(()));

    for (field, facts) in [
        ("jit_time_ms", PlanFacts { jit_time_ms: Some(0.0), ..PlanFacts::default() }),
        ("trigger_timings", PlanFacts { trigger_timings: vec![trigger], ..PlanFacts::default() }),
    ] {
        let mut portable = culprit_model::plan::PortablePlan { facts, ..neutral.portable().clone() };
        let claims = PlanClaims(&portable);
        assert_eq!(sql_server.admit_value(&claims), Err(ValueAdmissionError::InvalidValue), "{field}");
        assert_eq!(
            culprit_portable_roster::builtin_roster().admit_value(&claims),
            Err(ValueAdmissionError::InvalidValue),
            "{field}"
        );
        for owner in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
            portable.engine = owner.clone();
            let plan = Plan::new(portable.clone()).unwrap();
            let bytes = serde_json::to_vec(&plan).unwrap();
            assert_eq!(roster(owner).admit_value(&plan), Ok(()), "{field}");
            assert_eq!(serde_json::to_vec(&plan).unwrap(), bytes, "{field}");
        }
    }
    for (field, facts) in isolated_fields!(PlanNodeFacts {
        parent_relationship: Some(PlanParentRelationship::Outer),
        estimated_rows_per_process: Some(0.0),
        workers_planned: Some(0),
        workers_launched: Some(0),
        hash_batches: Some(0),
        hash_aggregate_batches: Some(0),
        rows_removed_by_recheck: Some(0.0),
        rows_removed_by_filter: Some(0.0),
        io_read_ms: Some(0.0),
        io_write_ms: Some(0.0),
        wal_bytes: Some(0.0),
        disk_usage_kb: Some(0.0),
        sort_space_kb: Some(0.0),
        sort_on_disk: Some(false),
        subplan_name: Some("SubPlan 1".into()),
        join_filter: Some(join_filter),
        aggregate_strategy: Some(aggregate_strategy),
    }) {
        let mut portable = neutral.portable().clone();
        portable.root.facts = facts;
        let claims = PlanClaims(&portable);
        assert_eq!(sql_server.admit_value(&claims), Err(ValueAdmissionError::InvalidValue), "{field}");
        assert_eq!(
            culprit_portable_roster::builtin_roster().admit_value(&claims),
            Err(ValueAdmissionError::InvalidValue),
            "{field}"
        );
        assert!(Plan::new(portable.clone()).is_err(), "{field}");
        let mut wire = serde_json::to_value(&neutral).unwrap();
        wire["root"]["facts"] = serde_json::to_value(&portable.root.facts).unwrap();
        let bytes = serde_json::to_vec(&wire).unwrap();
        for policy in [&sql_server, &culprit_portable_roster::builtin_roster()] {
            assert!(Plan::decode_wire(&bytes, policy, None).is_err(), "{field}");
        }
        for owner in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
            portable.engine = owner.clone();
            let plan = Plan::new(portable.clone()).unwrap();
            let bytes = serde_json::to_vec(&plan).unwrap();
            assert_eq!(roster(owner).admit_value(&plan), Ok(()), "{field}");
            assert_eq!(serde_json::to_vec(&plan).unwrap(), bytes, "{field}");
            let saved = Plan::decode_wire(&bytes, &roster(plan.engine.clone()), None).unwrap();
            assert_eq!(serde_json::to_vec(&saved).unwrap(), bytes, "{field}");
        }
    }
    let relationship = PlanParentRelationship::Outer;
    assert_eq!(culprit_portable_roster::builtin_roster().admit_value(&relationship), Ok(()));
}

#[test]
fn parameters_claim_the_format_when_attached_and_keep_structural_validation() {
    let mut context =
        PlanParameterContext { retrieved_from_cache: None, parameters: vec![], uses: vec![], issues: vec![] };
    assert_producer("present empty parameter context", culprit_portable_roster::engine_ids::MSSQL, |plan| {
        plan.facts.parameter_context = Some(context.clone())
    });
    context.retrieved_from_cache = Some(false);
    assert_producer("measured false cache verdict", culprit_portable_roster::engine_ids::MSSQL, |plan| {
        plan.facts.parameter_context = Some(context.clone())
    });
    context.parameters.push(PlanParameter {
        name: Some("@p".into()),
        data_type: Some("int".into()),
        compiled: PlanParameterValueState::Recorded,
        runtime: PlanParameterValueState::Recorded,
        comparison: PlanParameterComparison::DifferentRepresentation,
        integer_values_equal: Some(false),
    });
    context.uses.push(PlanParameterUse { parameter_index: 0, node_id: 7, kind: PlanParameterUseKind::EqualitySeek });
    assert_producer("qualified parameter and use", culprit_portable_roster::engine_ids::MSSQL, |plan| {
        plan.facts.parameter_context = Some(context.clone())
    });
    for roster in
        [culprit_portable_roster::builtin_subset(&[]).unwrap(), roster(culprit_portable_roster::engine_ids::MSSQL)]
    {
        assert_eq!(roster.admit_value(&context.parameters[0]), Ok(()));
        assert_eq!(roster.admit_value(&context.uses[0]), Ok(()));
    }
    context.uses[0].parameter_index = 1;
    for roster in
        [culprit_portable_roster::builtin_subset(&[]).unwrap(), roster(culprit_portable_roster::engine_ids::MSSQL)]
    {
        assert_eq!(roster.admit_value(&context), Err(ValueAdmissionError::InvalidValue));
    }
    let mut plan = sqlite_plan();
    plan.facts_mut().parameter_context =
        Some(PlanParameterContext { retrieved_from_cache: None, parameters: vec![], uses: vec![], issues: vec![] });
    let sqlite = roster(culprit_portable_roster::engine_ids::SQLITE);
    assert_eq!(
        crate::engines::PlanView::resolve(&plan, &sqlite).err(),
        sqlite.resolve(&culprit_portable_roster::engine_ids::MSSQL).err()
    );
}

#[test]
fn typed_names_and_native_counters_survive_redaction_and_reopen() {
    use culprit_model::{PlanRelationKind, PlanRelationName, SqlIdent, plan::PlanIndexHint};
    use culprit_mssql_portable::plan::MssqlPlanFacts;
    use culprit_portable_roster::{AnyNativePlan, BuiltinPlanExt, engine_ids as ids};

    let roster = roster(ids::MSSQL);
    let mut portable = crate::test_support::plan_fixture(ids::MSSQL);
    let name = |decoded| SqlIdent::new(decoded).unwrap();
    let target =
        PlanRelationName { catalog: Some(name("local_catalog")), schema: Some(name("s.on")), relation: name("a.b") };
    portable.root.names.relation = Some(target.clone());
    portable.root.facts.relation_kind = Some(PlanRelationKind::IndexedView);
    portable.index_hints.push(PlanIndexHint {
        target: Some(target),
        equality: vec![name("using")],
        inequality: vec![name("x\"y")],
        include: Vec::new(),
        impact_pct: 4.0,
    });
    let io = culprit_mssql_portable::plan::page_server_io::PlanPageServerIo {
        threads_observed: 1,
        reads: Some(u64::MAX.to_string()),
        read_aheads: Some("0".into()),
        lob_reads: Some("0".into()),
        lob_read_aheads: Some("0".into()),
        issues: Vec::new(),
    };
    let native = AnyNativePlan::Mssql(Box::new(MssqlPlanFacts {
        page_server_io: [(1, io.clone())].into(),
        ..Default::default()
    }));
    let original = Plan::from_parts(portable, Some(native)).unwrap();
    let view = crate::engines::PlanView::resolve(&original, &roster).unwrap();
    let redacted = crate::redact::redact_plan_in(view);
    let bytes = serde_json::to_vec(&redacted).unwrap();
    let reopened = Plan::decode_wire(&bytes, &roster, Some(&ids::MSSQL)).unwrap();
    let relation = reopened.root.names.relation.as_ref().unwrap();
    assert_eq!(relation.catalog.as_ref().unwrap().as_str(), "local_catalog");
    assert_eq!(relation.schema.as_ref().unwrap().as_str(), "s.on");
    assert_eq!(relation.relation.as_str(), "a.b");
    assert_eq!(reopened.root.facts.relation_kind, Some(PlanRelationKind::IndexedView));
    assert_eq!(reopened.index_hints[0].target.as_ref(), Some(relation));
    assert_eq!(reopened.index_hints[0].inequality[0].as_str(), "x\"y");
    assert_eq!(reopened.mssql_facts().unwrap().page_server_io[&1], io);
}
