use super::{insights_for, test_source};
use culprit_core::{
    analysis::mssql_plan_capture::parse_retained_definition,
    facts::mssql::{bind_retained_definition, cache_input_origin},
    plan_facts::RelationalInputKind,
    t,
    telemetry::*,
};
use culprit_mssql_provider::native_test_support::plan_inspection;

#[test]
fn oversized_optional_native_binding_rosters_keep_retained_sql_plan_and_statement_counters() {
    let source = test_source(SnapshotDataset::RetainedPlans);
    for count in [MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_BINDINGS + 1] {
        let mut definition = bind_retained_definition(
            plan_inspection::retained_original_joined_parameter(count, false, cache_input_origin(&source)).unwrap(),
            Some(&source),
        )
        .unwrap();
        assert!(definition.statement.payload.is_available());
        assert!(definition.batch_plan.payload.is_available());
        assert!(definition.module_parameters.is_some());
        assert!(definition.statement_executions.is_some());
        if count == MAX_MSSQL_RELATIONAL_INPUT_BINDINGS {
            let proof = definition.relational_input_proof.as_ref().expect("the largest supported native roster");
            assert_eq!(proof.bindings.len(), count);
            assert_eq!(serde_json::to_vec(proof).unwrap().len(), 6_962);
            assert!(culprit_core::telemetry::retained_relational_inputs_match(proof, &source, &definition));
        } else {
            assert!(definition.relational_input_proof.is_none(), "unavailable proof must not discard native bodies");
        }
        definition.relational_input_proof = None;
        let unbound = bind_retained_definition(
            plan_inspection::retained_original_joined_parameter(count, false, None).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(definition, unbound);
        assert!(plan_inspection::retained_original_joined_parameter(count, true, cache_input_origin(&source)).is_err());
    }
}

#[test]
fn same_read_original_module_and_selected_statement_reach_actual_tvp_analysis_without_borrowing_other_definitions() {
    let source = test_source(SnapshotDataset::RetainedPlans);
    let definition =
        bind_retained_definition(plan_inspection::retained_original_tvp(None, None).unwrap(), None).unwrap();
    assert!(definition.statement.payload.is_available());
    assert!(definition.module_parameters.is_some());
    let plan = parse_retained_definition(&definition, &source).unwrap();
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::TableValuedParameter);
    assert_eq!(plan.root.act_rows, Some(1000.0));
    assert_eq!(plan.root.facts().access_rows.unwrap().actual_total, Some(10000.0));
    assert!(plan.root.facts().scan_completion.as_ref().unwrap().is_single_completed_serial_scan());
    let insight = insights_for(&plan).into_iter().find(|insight| insight.rule.as_str() == "misestimate").unwrap();
    assert!(insight.detail.contains(&t!(
        "insight.relational_input.completed_input_counts",
        estimated = "100",
        actual = "10K"
    )));
    assert!(insight.fix_sql.is_none());

    for field in ["module", "statement", "scope"] {
        let mut missing = definition.clone();
        match field {
            "module" => missing.module_parameters = None,
            "statement" => {
                missing.statement.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
            }
            "scope" => missing.module_parameters.as_mut().unwrap().database_id += 1,
            _ => unreachable!(),
        }
        if field == "scope" {
            assert!(parse_retained_definition(&missing, &source).is_err());
        } else {
            let unknown = parse_retained_definition(&missing, &source).unwrap();
            assert_eq!(unknown.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::Unknown);
            assert_eq!(unknown.root.act_rows, Some(1000.0));
        }
    }
}

#[test]
fn oversized_statement_retention_parses_retained_plan_with_unknown_relational_input() {
    let record =
        bind_retained_definition(plan_inspection::retained_original_tvp(Some(16), None).unwrap(), None).unwrap();
    assert!(matches!(
        record.statement.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(record.batch_plan.payload.is_available());
    let plan = parse_retained_definition(&record, &test_source(SnapshotDataset::RetainedPlans)).unwrap();
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::Unknown);
}

#[test]
fn a_plan_prefix_shorter_than_the_original_source_withholds_optional_proof_without_invalidating_the_row() {
    let source = test_source(SnapshotDataset::RetainedPlans);
    assert!(culprit_core::telemetry::source_supports_parameter_context(&source));
    let definition = bind_retained_definition(
        plan_inspection::retained_original_prefix(cache_input_origin(&source)).unwrap(),
        Some(&source),
    )
    .unwrap();
    assert!(definition.is_valid());
    assert!(definition.statement.payload.is_available());
    assert!(definition.batch_plan.payload.is_available());
    assert!(definition.parameter_context_proof.is_none());
    let record = ObjectDefinitionRecord::new(
        "retained-plan".into(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlRetainedPlan(Box::new(definition)),
        )),
    )
    .unwrap();
    assert!(record.is_valid());
}
