use super::fixture::mark_parallel_settings;
use super::insight_items;
use culprit_portable_roster::engine_ids as ids;

use culprit_model::plan::{
    MEASURED_KEPT, NodeKind, PARALLEL_THREADS, PlanNode,
    facts::{PlanExecutionMode, PlanFacts, PlanNodeFacts},
};
use culprit_portable_roster::BuiltinPlan as Plan;

fn plan() -> Plan {
    let mut p = base_plan();
    super::edit(&mut p, |p| p.kind = culprit_model::plan::PlanKind::Actual);
    *p.facts_mut() = PlanFacts::default();
    super::edit(&mut p, |p| {
        p.props.clear();
        p.root = scan();
        p.root.act_rows = Some(10.0);
        p.root.act_executions = Some(1.0);
        p.root.act_time_ms = Some(20.0);
    });
    p
}

/// A facts object as Culprit writes one, with `fields` set in it.
fn facts_json<T: Default + serde::Serialize>(fields: serde_json::Value) -> serde_json::Value {
    let mut value = serde_json::to_value(T::default()).unwrap();
    for (key, field) in fields.as_object().unwrap() {
        value[key] = field.clone();
    }
    value
}

#[test]
fn statement_facts_drive_actuals_and_memory_advice_without_display_properties() {
    let mut p = plan();
    // What the engine's display says is for reading: it drives no calculation.
    super::edit(&mut p, |p| {
        p.props.insert("MemoryGrantedKB".into(), "1024000".into());
        p.props.insert("MemoryMaxUsedKB".into(), "1".into());
        p.props.insert("ElapsedMs".into(), "999".into());
    });
    assert!(!insight_items(&p).iter().any(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MemoryGrant.id()));
    *p.facts_mut() = PlanFacts { elapsed_ms: Some(0.0), memory_granted_kb: Some(1024000.0), ..Default::default() };
    let summary = culprit_core::actual::actual_summary_in(crate::fixture_admission::admit_plan(&p)).unwrap();
    assert_eq!((summary.elapsed_ms, summary.memory_used_kb), (Some(0.0), None));
    assert!(
        !insight_items(&p).iter().any(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MemoryGrant.id()),
        "unknown use is not zero use"
    );
    p.facts_mut().memory_max_used_kb = Some(0.0);
    assert!(insight_items(&p).iter().any(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MemoryGrant.id()));
    super::edit(&mut p, |p| p.props.clear());
    let reread: Plan = serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
    let summary = culprit_core::actual::actual_summary_in(crate::fixture_admission::admit_plan(&reread)).unwrap();
    assert_eq!((summary.elapsed_ms, summary.memory_used_kb), (Some(0.0), Some(0.0)));
    assert!(
        insight_items(&reread).iter().any(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MemoryGrant.id())
    );
}

#[test]
fn invalid_imported_numbers_become_unknown_and_do_not_revive_legacy_properties() {
    let mut p = plan();
    super::edit(&mut p, |p| p.props.insert("MemoryMaxUsedKB".into(), "0".into()));
    let mut value = serde_json::to_value(&p).unwrap();
    value["facts"] = facts_json::<PlanFacts>(
        serde_json::json!({"memory_granted_kb": 1024000, "memory_max_used_kb": -1, "elapsed_ms": -1}),
    );
    value["root"]["facts"] = facts_json::<PlanNodeFacts>(serde_json::json!({"measured_kept_share": 1.1,
        "estimated_filtered_percent": -1, "workers_planned": -1, "workers_launched": 0, "hash_batches": 1.5}));
    // Test scalar decoding before owner admission. PostgreSQL worker counts
    // attached to a SQL Server wire plan are a separate structural refusal.
    let portable: culprit_model::plan::PortablePlan = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(portable.root.facts().workers_planned, None);
    assert_eq!(portable.root.facts().workers_launched, Some(0));
    assert!(serde_json::from_value::<Plan>(value.clone()).is_err());
    value["root"]["facts"].as_object_mut().unwrap().remove("workers_launched");
    value["root"]["facts"].as_object_mut().unwrap().remove("workers_planned");
    let p: Plan = serde_json::from_value(value).unwrap();
    assert_eq!(p.facts().memory_max_used_kb, None);
    assert_eq!(p.facts().elapsed_ms, None);
    assert_eq!(p.root.facts().measured_kept_share, None);
    assert_eq!(p.root.facts().estimated_filtered_percent, None);
    assert_eq!(p.root.facts().workers_planned, None);
    assert_eq!(p.root.facts().workers_launched, None);
    assert_eq!(p.root.facts().hash_batches, None);
    assert!(!insight_items(&p).iter().any(|i| i.rule == culprit_mssql_portable::plan::MssqlPlanRule::MemoryGrant.id()));
}

#[test]
fn worker_advice_uses_typed_counts_and_explicit_unknowns_withdraw_stale_warnings() {
    let mut p = plan();
    super::edit(&mut p, |p| {
        p.engine = ids::POSTGRES;
        p.root.op = "Gather".into();
        p.root.props.insert("Workers Planned".into(), "4".into());
        p.root.props.insert("Workers Launched".into(), "4".into());
        *p.root.facts_mut() =
            PlanNodeFacts { workers_planned: Some(4), workers_launched: Some(0), ..Default::default() };
    });
    let rules = |p: &Plan| insight_items(p).into_iter().map(|i| i.rule.to_string()).collect::<Vec<_>>();
    assert!(rules(&p).contains(&"workers-short".into()), "the typed count, not the display's");
    // An unknown launch count withdraws the warning, whatever the display says.
    super::edit(&mut p, |p| p.root.facts_mut().workers_launched = None);
    assert!(!rules(&p).contains(&"workers-short".into()));
}

#[test]
fn parallel_skew_uses_real_workers_and_display_counts_allocate_none() {
    let mut n = scan();
    n.act_rows = Some(100000.0);
    n.props.insert("ThreadCount".into(), "4294967295".into());
    n.props.insert("ThreadRowsMax".into(), "90000".into());
    assert_eq!(parallel_distribution_for_fixture(&n, ids::MSSQL), None, "display counts are no workers");
    n.runtime =
        Some(culprit_model::actual::NodeRuntime { thread_rows: vec![90000.0, 3000.0, 2000.0], ..Default::default() });
    assert_eq!(parallel_distribution_for_fixture(&n, ids::MSSQL), Some((3, 95000.0, 90000.0)));
    for engine in [ids::MYSQL, ids::SQLITE] {
        assert_eq!(parallel_distribution_for_fixture(&n, engine), None);
    }
    n.runtime.as_mut().unwrap().thread_rows[1] = -1.0;
    assert_eq!(parallel_distribution_for_fixture(&n, ids::MSSQL), None);
}

#[test]
fn spill_sizes_keep_native_precision_and_do_not_use_stale_property_fallbacks() {
    let mut n = scan();
    n.props.insert("TempdbWritesPages".into(), "8".into());
    assert_eq!(culprit_model::plan::facts::spill_pages(&n), None, "a display number is not a spill");
    n.runtime = Some(culprit_model::actual::NodeRuntime { spill_pages: Some(0.0), ..Default::default() });
    assert_eq!(culprit_model::plan::facts::spill_pages(&n), Some(0.0));
    n.runtime.as_mut().unwrap().spill_pages = Some(19.0);
    assert_eq!(culprit_model::plan::facts::spill_pages(&n), Some(19.0));
}

#[test]
fn changed_columns_keep_schema_and_target_type_and_can_be_withdrawn() {
    let mut p = plan();
    let expr = |schema| format!("CONVERT_IMPLICIT(nvarchar(64),[db].[{schema}].[jobs].[name],0)=[@p1]");
    let a = expr("current");
    let b = expr("archive");
    *p.facts_mut() = PlanFacts {
        conversions: vec![culprit_model::plan::facts::PlanConversion {
            issue: culprit_model::plan::facts::PlanConversionIssue::SeekPlan,
            expression: format!("{a} AND {b}"),
        }],
        ..Default::default()
    };
    let column =
        |schema, ty| culprit_checks::plan_catalog::CatalogColumn { schema, table: "jobs", name: "name", data_type: ty };
    culprit_core::analysis::plan_catalog::apply_changed_columns(
        &mut p,
        &[column("current", "nvarchar(64)"), column("archive", "varchar(64)")],
    );
    assert!(culprit_plans::insights::current_conversions(&p, &a).is_empty());
    assert_eq!(culprit_plans::insights::current_conversions(&p, &b).len(), 1);
    let another_target = "CONVERT_IMPLICIT(varbinary(64),[db].[current].[jobs].[name],0)=[@p1]";
    assert_eq!(culprit_plans::insights::current_conversions(&p, another_target).len(), 1);
    culprit_core::analysis::plan_catalog::apply_changed_columns(&mut p, &[]);
    assert_eq!(culprit_plans::insights::current_conversions(&p, &a).len(), 1);
    assert!(!p.props.contains_key(culprit_plans::insights::CHANGED_SINCE_CAPTURE));
}

#[test]
fn conversion_context_resolves_native_aliases_and_refuses_aliases_shared_by_different_tables() {
    let mut p = plan();
    super::fixture::edit(&mut p, |p| {
        p.root.object = Some("current.jobs".into());
        p.root.facts = PlanNodeFacts { table_alias: Some("j".into()), ..Default::default() };
    });
    let aliased = "CONVERT_IMPLICIT(nvarchar(64),[j].[name],0)=[@p1]";
    let physical = "CONVERT_IMPLICIT(nvarchar(64),[db].[current].[jobs].[name] as [j].[name],0)=[@p1]";
    super::edit(&mut p, |p| p.root.predicate = Some(physical.into()));
    *p.facts_mut() = PlanFacts {
        conversions: vec![culprit_model::plan::facts::PlanConversion {
            issue: culprit_model::plan::facts::PlanConversionIssue::SeekPlan,
            expression: aliased.into(),
        }],
        ..Default::default()
    };
    let column = culprit_checks::plan_catalog::CatalogColumn {
        schema: "current",
        table: "jobs",
        name: "name",
        data_type: "nvarchar(64)",
    };
    culprit_core::analysis::plan_catalog::apply_changed_columns(&mut p, std::slice::from_ref(&column));
    assert!(culprit_plans::insights::current_conversions(&p, aliased).is_empty());
    assert!(culprit_plans::insights::current_conversions(&p, physical).is_empty());
    let mut other = p.root.clone();
    other.id = p.root.id + 1;
    other.object = Some("archive.jobs".into());
    super::fixture::set_names(&mut other);
    other.children.clear();
    super::edit(&mut p, |p| p.root.children = vec![other]);
    culprit_core::analysis::plan_catalog::apply_changed_columns(&mut p, &[column]);
    assert_eq!(culprit_plans::insights::current_conversions(&p, aliased).len(), 1);
    assert!(culprit_plans::insights::current_conversions(&p, physical).is_empty());
    super::fixture::edit(&mut p, |p| p.root.children[0].object = None);
    culprit_core::analysis::plan_catalog::apply_changed_columns(&mut p, &[]);
    assert_eq!(culprit_plans::insights::current_conversions(&p, physical)[0].0, "jobs.name");
    let quoted_as = "CONVERT_IMPLICIT(nvarchar(64),[db].[current].[jobs as old].[name],0)=[@p1]";
    assert_eq!(culprit_plans::insights::current_conversions(&p, quoted_as)[0].0, "jobs as old.name");
    let column = culprit_checks::plan_catalog::CatalogColumn {
        schema: "current",
        table: "jobs",
        name: "name",
        data_type: "nvarchar(64)",
    };
    culprit_core::analysis::plan_catalog::apply_changed_columns(&mut p, &[column]);
    assert_eq!(culprit_plans::insights::current_conversions(&p, aliased).len(), 1);
}

#[test]
fn typed_fact_redaction_masks_values_and_preserves_measurements_and_original_evidence() {
    let mut p = plan();
    *p.facts_mut() = PlanFacts {
        elapsed_ms: Some(0.004),
        compiled_parameters: Some("@p1 = N'PLANTED_PARAMETER'".into()),
        conversions: vec![culprit_model::plan::facts::PlanConversion {
            issue: culprit_model::plan::facts::PlanConversionIssue::SeekPlan,
            expression: "CONVERT_IMPLICIT(nvarchar(64),[db].[shop].[t].[c],0)=N'PLANTED_CONVERT'".into(),
        }],
        generic_plan_reason: Some("Planned with `x = 123` and 'PLANTED_GENERIC'".into()),
        ..Default::default()
    };
    super::edit(&mut p, |p| {
        p.root.facts = PlanNodeFacts {
            conditions: vec!["value = N'PLANTED_CONDITION'".into()],
            selectivity_guess: Some("For 'PLANTED_GUESS'".into()),
            ..Default::default()
        }
    });
    let redacted = crate::plan_boundary::redact_fixture(crate::fixture_admission::admit_plan(&p));
    assert!(!serde_json::to_string(&redacted).unwrap().contains("PLANTED_"));
    assert_eq!(redacted.facts().elapsed_ms, Some(0.004));
    assert!(p.facts().compiled_parameters.as_ref().unwrap().contains("PLANTED_PARAMETER"));
    let mut postgres = plan();
    super::edit(&mut postgres, |postgres| {
        postgres.engine = ids::POSTGRES;
        postgres.root.facts_mut().join_filter = Some("value = 'PLANTED_JOIN'".into());
    });
    let redacted = crate::plan_boundary::redact_fixture(crate::fixture_admission::admit_plan(&postgres));
    assert!(!redacted.root.facts().join_filter.as_deref().unwrap().contains("PLANTED_JOIN"));
}

#[test]
fn redacting_plan_expressions_preserves_subplan_references_but_masks_lookalike_values() {
    let mut p = plan();
    super::edit(&mut p, |p| {
        p.engine = ids::POSTGRES;
        p.root.predicate = Some("value = 123 AND (SubPlan 12) AND label = 'SubPlan 456'".into());
        p.root.facts = PlanNodeFacts { conditions: vec![p.root.predicate.clone().unwrap()], ..Default::default() };
    });
    let redacted = crate::plan_boundary::redact_fixture(crate::fixture_admission::admit_plan(&p));
    let predicate = redacted.root.predicate.as_ref().unwrap();
    assert!(predicate.contains("(SubPlan 12)"));
    assert!(!predicate.contains("123") && !predicate.contains("456"));
    assert!(redacted.root.facts().conditions[0].contains("(SubPlan 12)"));
}

#[test]
fn row_width_uses_typed_evidence_without_reviving_stale_display_numbers() {
    let mut p = plan();
    super::edit(&mut p, |p| p.root.props.insert("AvgRowSize".into(), "8000".into()));
    assert_eq!(culprit_core::signals::plan_row_bytes(&p), None, "a display number is not evidence");
    super::edit(&mut p, |p| p.root.facts_mut().estimated_row_bytes = Some(64.0));
    assert_eq!(culprit_core::signals::plan_row_bytes(&p), Some(64.0));
}

#[test]
fn refreshing_parallel_settings_withdraws_stale_context_and_keeps_valid_zero() {
    use culprit_plans::insights::{COST_THRESHOLD, DATABASE_MAXDOP, SERVER_MAXDOP};
    let mut p = plan();
    let owner = p.engine.clone();
    super::edit(&mut p, |p| p.props.insert(SERVER_MAXDOP.into(), "1".into()));
    mark_parallel_settings(&mut p, &owner, &[(DATABASE_MAXDOP, "0".into()), (COST_THRESHOLD, "50".into())]);
    let foreign = if owner == ids::POSTGRES { ids::MSSQL } else { ids::POSTGRES };
    let before = serde_json::to_value(&p).unwrap();
    mark_parallel_settings(&mut p, &foreign, &[(SERVER_MAXDOP, "1".into())]);
    assert_eq!(serde_json::to_value(&p).unwrap(), before);
    assert_eq!((p.facts().server_maxdop, p.facts().database_maxdop), (None, Some(0)));
    assert!(!p.props.contains_key(SERVER_MAXDOP));
    mark_parallel_settings(&mut p, &owner, &[(SERVER_MAXDOP, "-1".into()), (COST_THRESHOLD, "NaN".into())]);
    assert_eq!(
        (p.facts().cost_threshold_for_parallelism, p.facts().server_maxdop, p.facts().database_maxdop),
        (None, None, None)
    );
    assert!(!p.props.contains_key(DATABASE_MAXDOP));
}

#[test]
fn trigger_measurements_reject_invalid_time_and_invalid_call_counts() {
    use culprit_model::actual::TriggerTiming;
    let mut p = plan();
    super::edit(&mut p, |p| p.engine = ids::POSTGRES);
    *p.facts_mut() = PlanFacts {
        trigger_timings: vec![
            TriggerTiming { name: "audit".into(), relation: None, time_ms: 0.004, calls: Some(1.0) },
            TriggerTiming { name: "missing calls".into(), relation: None, time_ms: 0.0, calls: Some(-1.0) },
            TriggerTiming { name: "invalid calls".into(), relation: None, time_ms: 1.0, calls: Some(1.5) },
            TriggerTiming { name: "invalid time".into(), relation: None, time_ms: -1.0, calls: Some(1.0) },
        ],
        ..Default::default()
    };
    let triggers = culprit_core::actual::trigger_timings_in(crate::fixture_admission::admit_plan(&p));
    assert_eq!(triggers.len(), 3);
    assert_eq!((triggers[0].time_ms, triggers[0].calls), (0.004, Some(1.0)));
    assert_eq!(triggers[1].calls, None);
    assert_eq!(triggers[2].calls, None);
    let imported: PlanFacts = serde_json::from_value(facts_json::<PlanFacts>(serde_json::json!({"trigger_timings":[
        {"name":"missing time"}, {"name":"invalid time","time_ms":-1},
        {"name":"zero","time_ms":0,"calls":1.5}, {"name":"measured","time_ms":0.004,"calls":1}
    ]})))
    .unwrap();
    assert_eq!(imported.trigger_timings.len(), 2);
    assert_eq!((imported.trigger_timings[0].time_ms, imported.trigger_timings[0].calls), (0.0, None));
    assert_eq!((imported.trigger_timings[1].time_ms, imported.trigger_timings[1].calls), (0.004, Some(1.0)));
}

fn scan() -> PlanNode {
    let mut n = base_plan().root.clone();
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

#[test]
fn tiny_observed_selectivity_keeps_its_precision_and_a_real_zero_remains_zero() {
    let mut n = scan();
    let exact = 1.0 / 9_000_000_000.0;
    n.facts = PlanNodeFacts { measured_kept_share: Some(exact), ..Default::default() };
    n.props.insert(MEASURED_KEPT.into(), "0.000000".into());
    assert_eq!(n.kept_share(), Some(exact));
    let reread: PlanNode = serde_json::from_value(serde_json::to_value(&n).unwrap()).unwrap();
    assert_eq!(reread.kept_share(), Some(exact));
    n.facts_mut().measured_kept_share = Some(0.0);
    assert_eq!(n.kept_share(), Some(0.0));
}

#[test]
fn invalid_selectivity_is_unknown_rather_than_an_empty_result() {
    for value in [f64::NAN, f64::INFINITY, -0.01, 1.1] {
        let mut n = scan();
        n.rows_read = None;
        n.table_rows = None;
        n.facts_mut().measured_kept_share = Some(value);
        assert_eq!(n.kept_share(), None, "{value}");
    }
    let mut n = scan();
    n.facts_mut().measured_kept_share = Some(0.0);
    assert_eq!(n.kept_share(), Some(0.0));
}

#[test]
fn runtime_threads_normalize_executions_independently_of_properties() {
    let mut n = scan();
    n.act_executions = Some(4.0);
    n.props.insert(PARALLEL_THREADS.into(), "4".into());
    n.facts_mut().parallel_threads = Some(2);
    assert_eq!(n.runs(), 3.0, "the typed thread count, not the display's");
    n.props.clear();
    assert_eq!(n.runs(), 3.0);
    n.act_executions = Some(0.0);
    assert_eq!(n.runs(), 0.0, "an operator that never ran is not one execution");
}

#[test]
fn a_prunable_partition_cannot_borrow_its_full_catalog_size_as_rows_read() {
    let mut n = scan();
    n.rows_read = None;
    n.facts_mut().partition_pruning = Some("Pruned when parameter values are known".into());
    assert_eq!(n.rows_read_total(), None);
    assert!(!n.reads_table_whole());
    n.props.clear();
    assert_eq!(n.rows_read_total(), None);
}

#[test]
fn execution_mode_facts_control_own_time_without_reading_display_labels() {
    let mut root = scan();
    root.id = 1;
    root.act_rows = Some(10.0);
    root.act_executions = Some(1.0);
    root.act_time_ms = Some(10.0);
    let mut child = scan();
    child.id = 2;
    child.act_rows = Some(10.0);
    child.act_executions = Some(1.0);
    child.act_time_ms = Some(6.0);
    root.children = vec![child];
    root.facts = PlanNodeFacts { actual_execution_mode: Some(PlanExecutionMode::Batch), ..Default::default() };
    root.props.insert("ActualExecutionMode".into(), "Row".into());
    let mut p = base_plan();
    super::edit(&mut p, |p| {
        p.kind = culprit_model::plan::PlanKind::Actual;
        p.root = root;
    });
    assert_eq!(culprit_model::plan::actual::self_times(&p).unwrap()[&1], 10.0);
    super::edit(&mut p, |p| {
        p.root.facts_mut().actual_execution_mode = Some(PlanExecutionMode::Row);
        p.root.facts_mut().estimated_execution_mode = Some(PlanExecutionMode::Batch);
        p.root.props.insert("ActualExecutionMode".into(), "Batch".into());
    });
    assert_eq!(culprit_model::plan::actual::self_times(&p).unwrap()[&1], 4.0);
}

#[test]
fn virtual_indexes_sample_limits_last_run_and_used_key_parts_follow_typed_facts() {
    let mut p = plan();
    // The display's values are for reading; the typed facts are what the plan is read by.
    super::edit(&mut p, |p| {
        p.props.insert("LastRunAt".into(), "2026-01-01T00:00:00Z".into());
        p.props.insert(culprit_plans::insights::LIMIT_ROWS.into(), "50".into());
        p.props.insert("VirtualIndexes".into(), "hypo_orders_a, hypo_orders_b".into());
        p.root.props.insert("used_key_parts".into(), "customer_id, created_at".into());
    });
    *p.facts_mut() = PlanFacts {
        last_run_at: Some(culprit_model::UtcInstant::parse("2026-02-01T12:00:00Z").unwrap()),
        sample_limit_rows: Some(25.0),
        virtual_indexes: vec!["hypo_only".into()],
        ..Default::default()
    };
    assert_eq!(
        culprit_core::actual::actual_summary_in(crate::fixture_admission::admit_plan(&p))
            .unwrap()
            .last_run_at
            .as_deref(),
        Some("2026-02-01T12:00:00Z")
    );
    assert_eq!(p.facts().sample_limit_rows, Some(25.0));
    assert_eq!(p.facts().virtual_indexes, vec!["hypo_only"]);

    super::edit(&mut p, |p| {
        p.engine = ids::MYSQL;
        p.root.facts_mut().used_key_parts = vec!["status".into()];
    });
    assert_eq!(crate::fixture_admission::admit_plan(&p).wire().root.facts().used_key_parts, vec!["status"]);
}

fn base_plan() -> Plan {
    crate::fixture_admission::parse_plan_fixture(
        r#"<ShowPlanXML><StmtSimple StatementText="SELECT id FROM shop.orders"><QueryPlan>
        <RelOp NodeId="1" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1"/>
        </QueryPlan></StmtSimple></ShowPlanXML>"#,
    )
    .unwrap()
}

fn parallel_distribution_for_fixture(
    node: &culprit_model::plan::PlanNode,
    id: culprit_model::EngineId,
) -> Option<(usize, f64, f64)> {
    let owner = culprit_portable_roster::builtin_roster().require(&id).unwrap();
    culprit_model::plan::facts::parallel_distribution_for(node, owner.spec().parallel_thread_rows_include_leader())
}
