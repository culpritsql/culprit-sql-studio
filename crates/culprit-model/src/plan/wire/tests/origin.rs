//! A portable plan may outlive its decoder. One populated field, even a zero
//! measurement on a descendant, must retain its producer constraints.
use super::fixture;
use crate::plan::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fields {
    Showplan,
    Heap,
    JsonExplain,
    HashColumns,
    Filesort,
    TemporaryTable,
    AutomaticIndex,
}

fn observed(plan: &PortablePlan) -> Vec<Fields> {
    let fields = plan.producer_fields();
    assert!(std::ptr::eq(fields.plan(), plan));
    [
        (Fields::Showplan, fields.has_showplan_fields()),
        (Fields::Heap, fields.has_heap_measurements()),
        (Fields::JsonExplain, fields.has_json_explain_fields()),
        (Fields::HashColumns, fields.has_hash_columns()),
        (Fields::Filesort, fields.has_filesort_fields()),
        (Fields::TemporaryTable, fields.has_temporary_table()),
        (Fields::AutomaticIndex, fields.has_automatic_index()),
    ]
    .into_iter()
    .filter_map(|(group, present)| present.then_some(group))
    .collect()
}

#[track_caller]
fn statement(expected: Fields, add: impl FnOnce(&mut PlanFacts)) {
    let mut plan = fixture(2);
    add(&mut plan.facts);
    assert_eq!(observed(&plan), [expected]);
}

#[track_caller]
fn operator(expected: Fields, add: impl FnOnce(&mut PlanNodeFacts)) {
    let mut plan = fixture(2);
    add(&mut plan.root.children[0].facts);
    assert_eq!(observed(&plan), [expected]);
}

fn conversion() -> PlanConversion {
    PlanConversion { issue: PlanConversionIssue::SeekPlan, expression: "CAST(id AS bigint)".into() }
}

#[test]
fn shared_measurements_and_unrelated_warnings_do_not_claim_an_owner() {
    let mut plan = fixture(2);
    assert!(observed(&plan).is_empty());
    plan.facts.elapsed_ms = Some(0.0);
    plan.warnings.push(PlanWarning::Misestimate);
    plan.root.warnings.push(PlanWarning::Spill);
    plan.root.facts.table_indexes = Some(vec![index(None)]);
    plan.root.facts.relational_input = Some(RelationalInput {
        kind: RelationalInputKind::TemporaryTable,
        provenance: RelationalInputProvenance::NativePlan,
    });
    assert!(observed(&plan).is_empty());
}

#[test]
fn showplan_statement_fields_stand_on_their_own() {
    use Fields::Showplan;
    statement(Showplan, |f| f.conversions.push(conversion()));
    statement(Showplan, |f| {
        f.changed_columns.push(PlanChangedColumn {
            catalog: None,
            schema: None,
            table: SqlIdent::new("orders").unwrap(),
            column: SqlIdent::new("id").unwrap(),
            data_type: "bigint".into(),
        })
    });
    statement(Showplan, |f| {
        f.parameter_context = Some(PlanParameterContext {
            retrieved_from_cache: Some(false),
            parameters: vec![],
            uses: vec![],
            issues: vec![],
        })
    });
    statement(Showplan, |f| {
        f.memory_grant_feedback = Some(PlanMemoryGrantFeedback {
            state: PlanMemoryGrantFeedbackState::Adjusting,
            previous_grant_kb: None,
            runtime_observed: false,
            issues: vec![],
        })
    });
    statement(Showplan, |f| f.cardinality_estimator = Some(150));
    statement(Showplan, |f| f.cost_threshold_for_parallelism = Some(5.0));
    statement(Showplan, |f| f.server_maxdop = Some(0));
    statement(Showplan, |f| f.database_maxdop = Some(1));
    statement(Showplan, |f| f.statement_hints = Some(PlanStatementHints { maxdop_one: true, forced_loop_join: false }));
    statement(Showplan, |f| f.parallelism_blocker = Some("SerialPlan".into()));
    statement(Showplan, |f| f.optimization_early_abort = Some("TimeOut".into()));
    statement(Showplan, |f| f.statistics_maintenance = Some("Auto".into()));
    statement(Showplan, |f| f.compiled_parameters = Some("@p".into()));
    statement(Showplan, |f| f.memory_grant_warning = Some("Excessive Grant".into()));
    statement(Showplan, |f| f.query_hash = Some("0x0123456789ABCDEF".into()));
}

#[test]
fn a_warning_or_index_hint_can_be_the_only_showplan_evidence() {
    let mut plan = fixture(2);
    plan.warnings.push(PlanWarning::MemoryGrant);
    assert_eq!(observed(&plan), [Fields::Showplan]);
    plan.warnings.clear();
    plan.root.children[0].warnings.push(PlanWarning::MissingStatistics);
    assert_eq!(observed(&plan), [Fields::Showplan]);
    plan.root.children[0].warnings.clear();
    plan.index_hints.push(PlanIndexHint {
        target: None,
        equality: vec![SqlIdent::new("id").unwrap()],
        inequality: vec![],
        include: vec![],
        impact_pct: 10.0,
    });
    assert_eq!(observed(&plan), [Fields::Showplan]);
}

#[test]
fn showplan_operator_fields_stand_on_their_own() {
    use Fields::Showplan;
    operator(Showplan, |f| f.index_spool = Some(PlanIndexSpool::Eager));
    operator(Showplan, |f| {
        f.access_rows = Some(PlanAccessRows { estimated_per_execution: None, actual_total: Some(0.0) })
    });
    operator(Showplan, |f| f.scan_completion = Some(PlanScanCompletion { parallel: Some(false), threads: vec![] }));
    operator(Showplan, |f| f.estimated_cpu_share = Some(0.0));
    operator(Showplan, |f| f.estimated_execution_mode = Some(PlanExecutionMode::Row));
    operator(Showplan, |f| f.actual_execution_mode = Some(PlanExecutionMode::Batch));
    operator(Showplan, |f| f.conversions.push(conversion()));
    operator(Showplan, |f| f.serial_execution_count = Some("1".into()));
    operator(Showplan, |f| f.hash_build_input = Some(0));
    operator(Showplan, |f| f.parallel_operator = Some(false));
    operator(Showplan, |f| f.estimated_rows_without_goal = Some(1.0));
    operator(Showplan, |f| f.exchange_spill = Some(false));
    operator(Showplan, |f| f.many_to_many = Some(false));
    operator(Showplan, |f| f.functions_in_seek_only = Some(false));
    operator(Showplan, |f| f.user_functions.push("compute".into()));
    operator(Showplan, |f| f.columns_without_statistics.push("status".into()));
}

#[test]
fn either_catalog_provenance_or_a_native_variable_identifies_a_relational_input() {
    use RelationalInputKind::{LocalTableVariable, TableValuedParameter, Unknown};
    use RelationalInputProvenance::{NativeDeclaration, NativeParameterMetadata, NativePlan};
    for (kind, provenance) in [
        (TableValuedParameter, NativePlan),
        (LocalTableVariable, NativePlan),
        (Unknown, NativeParameterMetadata),
        (Unknown, NativeDeclaration),
    ] {
        operator(Fields::Showplan, |f| f.relational_input = Some(RelationalInput { kind, provenance }));
    }
}

#[test]
fn json_explain_fields_do_not_imply_heap_access_or_a_specific_family_member() {
    use Fields::JsonExplain;
    statement(JsonExplain, |f| f.jit_time_ms = Some(0.0));
    statement(JsonExplain, |f| {
        f.trigger_timings.push(TriggerTiming { name: "update".into(), relation: None, time_ms: 0.0, calls: Some(1.0) })
    });
    operator(JsonExplain, |f| f.estimated_rows_per_process = Some(1.0));
    operator(JsonExplain, |f| f.disk_usage_kb = Some(0.0));
    operator(JsonExplain, |f| f.sort_space_kb = Some(0.0));
    operator(JsonExplain, |f| f.rows_removed_by_recheck = Some(0.0));
    operator(JsonExplain, |f| f.rows_removed_by_filter = Some(0.0));
    operator(JsonExplain, |f| f.io_read_ms = Some(0.0));
    operator(JsonExplain, |f| f.io_write_ms = Some(0.0));
    operator(JsonExplain, |f| f.wal_bytes = Some(0.0));
    operator(JsonExplain, |f| f.hash_batches = Some(1));
    operator(JsonExplain, |f| f.hash_aggregate_batches = Some(1));
    operator(JsonExplain, |f| f.workers_planned = Some(0));
    operator(JsonExplain, |f| f.workers_launched = Some(0));
    operator(JsonExplain, |f| f.sort_on_disk = Some(false));
    operator(JsonExplain, |f| f.join_filter = Some("a.id = b.id".into()));
    operator(JsonExplain, |f| f.subplan_name = Some("SubPlan 1".into()));
    operator(JsonExplain, |f| f.aggregate_strategy = Some("Hashed".into()));
    operator(JsonExplain, |f| f.parent_relationship = Some(PlanParentRelationship::Inner));
}

#[test]
fn filesort_and_index_details_do_not_claim_a_temporary_table() {
    use Fields::Filesort;
    statement(Filesort, |f| f.sample_source = Some(PlanSampleSource::Digest));
    operator(Filesort, |f| f.filesort = Some(false));
    operator(Filesort, |f| f.estimated_filtered_percent = Some(0.0));
    operator(Filesort, |f| f.sort_merge_passes = Some(0));
    operator(Filesort, |f| f.join_buffer = Some("hash join".into()));
    operator(Filesort, |f| f.join_buffer_join_type = Some("inner".into()));
    operator(Filesort, |f| f.dependent = Some(false));
    operator(Filesort, |f| f.cacheable = Some(true));
    operator(Filesort, |f| f.expression_cache = true);
    operator(Filesort, |f| f.used_key_parts.push("id".into()));
    operator(Filesort, |f| f.possible_index_names.push("order_id".into()));
    operator(Fields::TemporaryTable, |f| f.temporary_table = Some(PlanTemporaryTableUse::Grouping));
    operator(Fields::AutomaticIndex, |f| {
        f.automatic_index = Some(PlanAutomaticIndex { on_catalog_table: Some(false), columns: vec!["id".into()] })
    });
}

fn index(hash_columns: Option<Vec<String>>) -> PlanIndexColumns {
    PlanIndexColumns { name: "order_id".into(), columns: vec!["id".into()], hash_columns }
}

#[test]
fn an_empty_hash_group_and_zero_heap_counts_still_identify_their_producers() {
    operator(Fields::HashColumns, |f| f.table_indexes = Some(vec![index(Some(vec![]))]));
    operator(Fields::HashColumns, |f| f.possible_index_columns = Some(vec![index(Some(vec!["id".into()]))]));
    operator(Fields::Heap, |f| f.heap_fetches = Some(0.0));
    operator(Fields::Heap, |f| f.lossy_heap_blocks = Some(0.0));
    operator(Fields::Heap, |f| f.exact_heap_blocks = Some(0.0));
}

#[test]
fn conflicting_evidence_survives_the_walk_for_owner_admission() {
    let mut plan = fixture(3);
    plan.facts.query_hash = Some("0x0123456789ABCDEF".into());
    plan.root.facts.workers_planned = Some(0);
    let child = &mut plan.root.children[0];
    child.facts.table_indexes = Some(vec![index(Some(vec![]))]);
    child.children[0].facts.filesort = Some(false);
    assert_eq!(observed(&plan), [Fields::Showplan, Fields::JsonExplain, Fields::HashColumns, Fields::Filesort]);
}
