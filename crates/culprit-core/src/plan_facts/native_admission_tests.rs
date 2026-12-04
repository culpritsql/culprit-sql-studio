use super::*;
use crate::{EngineId, EngineOwners, Plan, Roster, Snapshot, engines::ValueAdmissionError};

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

fn assert_fixed(name: &str, value: &impl EngineOwners<EngineId>, owner: EngineId) {
    let excluding = culprit_portable_roster::builtin_subset(&[]).unwrap();
    assert_eq!(roster(owner.clone()).admit_value(value), Ok(()), "{name}");
    assert_eq!(
        excluding.admit_value(value),
        Err(ValueAdmissionError::Refused(excluding.resolve(&owner).unwrap_err())),
        "{name}"
    );
}

fn samples() -> Vec<Plan> {
    serde_json::from_str::<Vec<crate::plan::PlanSample>>(include_str!("../../../../fixtures/plan-samples.json"))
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
    Plan::new(crate::plan::plan_fixture(crate::engine_ids::SQLITE)).unwrap()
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
    assert_eq!(plan.engine.clone(), crate::engine_ids::POSTGRES);
    assert_eq!(plan.facts.memory_granted_kb, Some(1024.0));
    for roster in [roster(crate::engine_ids::POSTGRES), culprit_portable_roster::builtin_roster()] {
        let view = crate::engines::PlanView::resolve(&plan, &roster).unwrap();
        let summary = crate::actual::actual_summary_in(view).unwrap();
        assert_eq!(serde_json::to_value(summary).unwrap(), saved["view"]["actual"]);
    }
}

#[test]
fn native_plan_records_keep_their_owner_without_their_plan() {
    let plans = samples();
    let nodes: Vec<_> = plans.iter().flat_map(Plan::nodes).collect();
    let conversion = plans.iter().flat_map(|plan| &plan.facts.conversions).next().unwrap();
    let mode = nodes.iter().find_map(|node| node.facts.estimated_execution_mode.as_ref()).unwrap();
    let rows = nodes.iter().find_map(|node| node.facts.access_rows.as_ref()).unwrap();
    let yugabyte: Snapshot = serde_json::from_str(YUGABYTE).unwrap();
    let (index, docdb) = yugabyte.indexes.iter().find_map(|index| Some((index, index.docdb.as_ref()?))).unwrap();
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
    let warning = crate::PlanWarning::MissingStatistics;
    let grant = crate::PlanWarning::MemoryGrant;
    let sample_source = PlanSampleSource::Digest;
    assert_fixed("conversion", conversion, crate::engine_ids::MSSQL);
    assert_fixed("estimated execution mode", mode, crate::engine_ids::MSSQL);
    assert_fixed("access rows", rows, crate::engine_ids::MSSQL);
    assert_fixed("index hint", hint, crate::engine_ids::MSSQL);
    assert_fixed("missing statistics", &warning, crate::engine_ids::MSSQL);
    assert_fixed("memory grant warning", &grant, crate::engine_ids::MSSQL);
    assert_fixed("DocDB hash columns", &hash_columns, crate::engine_ids::YUGABYTE);
    assert_fixed(
        "temporary grouping",
        &PlanNodeFacts { temporary_table: Some(temporary_table), ..Default::default() },
        crate::engine_ids::MYSQL,
    );
    assert_fixed("sample source", &sample_source, crate::engine_ids::MYSQL);
    assert_fixed("automatic index", automatic_index, crate::engine_ids::SQLITE);

    assert_eq!(
        culprit_portable_roster::builtin_roster().admit_value(&conversion.issue),
        Err(ValueAdmissionError::InvalidValue)
    );
    assert_fixed(
        "present empty hash group",
        &PlanIndexColumns { hash_columns: Some(vec![]), ..hash_columns.clone() },
        crate::engine_ids::YUGABYTE,
    );
    let index = PlanIndexColumns { hash_columns: None, ..hash_columns };
    assert_eq!(culprit_portable_roster::builtin_subset(&[]).unwrap().admit_value(&index), Ok(()));
}

#[test]
fn each_showplan_annotation_is_sufficient_to_claim_sql_server() {
    let plans = samples();
    let conversion = plans.iter().flat_map(|plan| &plan.facts.conversions).next().unwrap().clone();
    let query_hash = plans.iter().find_map(|plan| plan.facts.query_hash.clone()).unwrap();
    // The catalog annotates these independently of the parser's warning list.
    let column = PlanChangedColumn {
        schema: Some(crate::SqlIdent::new("dbo").unwrap()),
        table: crate::SqlIdent::new("orders").unwrap(),
        column: crate::SqlIdent::new("customer_id").unwrap(),
        data_type: "int".into(),
    };
    let sqlite = roster(crate::engine_ids::SQLITE);
    let sql_server = roster(crate::engine_ids::MSSQL);
    let neutral = sqlite_plan();
    assert_eq!(sqlite.admit_value(&neutral), Ok(()));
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
        let mut portable = crate::PortablePlan { facts, ..neutral.portable().clone() };
        let plan = Plan::new(portable.clone()).unwrap();
        assert_eq!(
            sqlite.admit_value(&plan),
            Err(ValueAdmissionError::Refused(sqlite.resolve(&crate::engine_ids::MSSQL).unwrap_err())),
            "{name}"
        );
        portable.engine = crate::engine_ids::MSSQL;
        let plan = Plan::new(portable).unwrap();
        let bytes = serde_json::to_vec(&plan).unwrap();
        assert_eq!(sql_server.admit_value(&plan), Ok(()), "{name}");
        assert_eq!(serde_json::to_vec(&plan).unwrap(), bytes, "{name}");
    }
    for (name, facts) in [
        ("operator conversion", PlanNodeFacts { conversions: vec![conversion], ..PlanNodeFacts::default() }),
        (
            "columns without statistics",
            PlanNodeFacts { columns_without_statistics: vec!["customer_id".into()], ..PlanNodeFacts::default() },
        ),
    ] {
        assert_fixed(name, &facts, crate::engine_ids::MSSQL);
    }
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
        assert_fixed(field, &facts, crate::engine_ids::MSSQL);
    }
    for (field, facts) in isolated_fields!(PlanNodeFacts {
        serial_execution_count: Some("1".into()),
        hash_build_input: Some(1),
        parallel_operator: Some(false),
        estimated_rows_without_goal: Some(0.0),
        exchange_spill: Some(true),
        many_to_many: Some(false),
        functions_in_seek_only: Some(false),
        user_functions: vec!["dbo.tax".into()],
    }) {
        assert_fixed(field, &facts, crate::engine_ids::MSSQL);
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
        assert_fixed(field, &facts, crate::engine_ids::MYSQL);
    }
    for (field, facts) in isolated_fields!(PlanNodeFacts {
        heap_fetches: Some(0.0),
        lossy_heap_blocks: Some(0.0),
        exact_heap_blocks: Some(0.0),
    }) {
        assert_fixed(field, &facts, crate::engine_ids::POSTGRES);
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
    let trigger = crate::actual::TriggerTiming {
        name: "audit".into(),
        relation: Some("orders".into()),
        time_ms: 0.0,
        calls: Some(0.0),
    };
    let yugabyte: Snapshot = serde_json::from_str(YUGABYTE).unwrap();
    let join_filter =
        snapshot_plans(&yugabyte).flat_map(Plan::nodes).find_map(|node| node.facts.join_filter.clone()).unwrap();
    let neutral = Plan::new(crate::plan::plan_fixture(crate::engine_ids::MSSQL)).unwrap();
    let sql_server = roster(crate::engine_ids::MSSQL);
    assert_eq!(sql_server.admit_value(&neutral), Ok(()));

    for (field, facts) in [
        ("jit_time_ms", PlanFacts { jit_time_ms: Some(0.0), ..PlanFacts::default() }),
        ("trigger_timings", PlanFacts { trigger_timings: vec![trigger], ..PlanFacts::default() }),
    ] {
        let mut portable = crate::PortablePlan { facts, ..neutral.portable().clone() };
        let plan = Plan::new(portable.clone()).unwrap();
        assert_eq!(sql_server.admit_value(&plan), Err(ValueAdmissionError::InvalidValue), "{field}");
        assert_eq!(
            culprit_portable_roster::builtin_roster().admit_value(&plan),
            Err(ValueAdmissionError::InvalidValue),
            "{field}"
        );
        for owner in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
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
        disk_usage_kb: Some(0.0),
        sort_space_kb: Some(0.0),
        sort_on_disk: Some(false),
        subplan_name: Some("SubPlan 1".into()),
        join_filter: Some(join_filter),
        aggregate_strategy: Some(aggregate_strategy),
    }) {
        let mut portable = neutral.portable().clone();
        portable.root.facts = facts;
        let plan = Plan::new(portable.clone()).unwrap();
        assert_eq!(sql_server.admit_value(&plan), Err(ValueAdmissionError::InvalidValue), "{field}");
        assert_eq!(
            culprit_portable_roster::builtin_roster().admit_value(&plan),
            Err(ValueAdmissionError::InvalidValue),
            "{field}"
        );
        for owner in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
            portable.engine = owner.clone();
            let plan = Plan::new(portable.clone()).unwrap();
            let bytes = serde_json::to_vec(&plan).unwrap();
            assert_eq!(roster(owner).admit_value(&plan), Ok(()), "{field}");
            assert_eq!(serde_json::to_vec(&plan).unwrap(), bytes, "{field}");
        }
    }
    let relationship = PlanParentRelationship::Outer;
    assert_eq!(
        culprit_portable_roster::builtin_roster().admit_value(&relationship),
        Err(ValueAdmissionError::InvalidValue)
    );
}

#[test]
fn empty_parameters_claim_the_format_and_detached_parameters_require_their_context() {
    let mut context =
        PlanParameterContext { retrieved_from_cache: None, parameters: vec![], uses: vec![], issues: vec![] };
    assert_fixed("present empty parameter context", &context, crate::engine_ids::MSSQL);
    context.retrieved_from_cache = Some(false);
    assert_fixed("measured false cache verdict", &context, crate::engine_ids::MSSQL);
    context.parameters.push(PlanParameter {
        name: Some("@p".into()),
        data_type: Some("int".into()),
        compiled: PlanParameterValueState::Recorded,
        runtime: PlanParameterValueState::Recorded,
        comparison: PlanParameterComparison::DifferentRepresentation,
        integer_values_equal: Some(false),
    });
    context.uses.push(PlanParameterUse { parameter_index: 0, node_id: 7, kind: PlanParameterUseKind::EqualitySeek });
    assert_fixed("qualified parameter and use", &context, crate::engine_ids::MSSQL);
    for roster in [culprit_portable_roster::builtin_subset(&[]).unwrap(), roster(crate::engine_ids::MSSQL)] {
        assert_eq!(roster.admit_value(&context.parameters[0]), Err(ValueAdmissionError::InvalidValue));
        assert_eq!(roster.admit_value(&context.uses[0]), Err(ValueAdmissionError::InvalidValue));
    }
    context.uses[0].parameter_index = 1;
    for roster in [culprit_portable_roster::builtin_subset(&[]).unwrap(), roster(crate::engine_ids::MSSQL)] {
        assert_eq!(roster.admit_value(&context), Err(ValueAdmissionError::InvalidValue));
    }
    let mut plan = sqlite_plan();
    plan.facts_mut().parameter_context =
        Some(PlanParameterContext { retrieved_from_cache: None, parameters: vec![], uses: vec![], issues: vec![] });
    let sqlite = roster(crate::engine_ids::SQLITE);
    assert_eq!(
        crate::engines::PlanView::resolve(&plan, &sqlite).err(),
        sqlite.resolve(&crate::engine_ids::MSSQL).err()
    );
}
