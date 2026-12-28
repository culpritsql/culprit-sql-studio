use super::fixture::Fixture;
use crate::capture_fixtures::object_definitions::bound_joins::object_definition_bound_join_evidence;
use crate::capture_fixtures::object_definitions::object_definition_evidence_cases;
use crate::capture_fixtures::object_definitions::object_definition_hydration_evidence;
use crate::capture_fixtures::object_definitions::object_definition_retained_input_evidence;
use crate::capture_fixtures::observations::memory_failure_evidence;
use culprit_core::{CachedPlanIdentity, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::Counter;
use culprit_model::plan::facts::RelationalInputKind;
use culprit_model::{MeasurementScope, coverage::SourceState, plan::PlanKind};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::DeliveryProblem,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    runtime_measurement::MeasurementValue,
};
use culprit_mssql::plan_cache::definitions::MssqlCachedPayload;
use culprit_mssql::plan_cache::definitions::scope::{bind_cached_relational_inputs, bind_retained_relational_inputs};
use culprit_portable_roster::engine_ids;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::reports::cached_plans::{CachedPlanLimit, CachedPlanPayload};
use culprit_protocol::{CollectionTarget, TelemetryStream};
use culprit_workspace::collected_resources;

mod memory_feedback;
mod page_server_io;
mod parameters;
mod tvp_loops;

fn case(index: usize) -> (CollectionDescription, Vec<TelemetryRecord>) {
    object_definition_evidence_cases().swap_remove(index)
}

fn definition(record: &TelemetryRecord) -> &ObjectDefinitionRecord {
    let TelemetryRecord::ObjectDefinition(definition) = record else { panic!("object definition") };
    definition
}

fn replace_fact(record: &mut TelemetryRecord, change: impl FnOnce(&mut ObjectDefinitionFact)) {
    let TelemetryRecord::ObjectDefinition(definition) = record else { panic!("object definition") };
    let mut fact = definition.fact.clone();
    change(&mut fact);
    *definition = ObjectDefinitionRecord::new(definition.source.clone(), fact).unwrap();
}

fn payload(raw: &str) -> MssqlCachedPayload {
    let mssql_payload_roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let mssql_payload_owner = mssql_payload_roster.require(&engine_ids::MSSQL).unwrap();
    MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(raw.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(raw.as_bytes()).into()),
        payload: culprit_plans::redact::plan_in(raw, mssql_payload_owner.plan_policy()),
    }
}

#[tokio::test]
async fn archived_cached_plan_uses_original_module_kind_without_manufacturing_runtime_evidence() {
    let (source, records) = case(0);
    let original = definition(&records[0]);
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
    )) = &original.fact
    else {
        panic!()
    };
    let identity = native.context.identity.clone();
    let key = original.key.clone();
    let fixture = Fixture::new(source.clone(), records).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let result = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
    assert_eq!(result.context.source, source);
    assert_eq!(result.context.records.len(), 3);
    let entry = result.report.entries.iter().find(|entry| entry.definition_key == key).unwrap();
    assert_eq!(entry.identity, Some(CachedPlanIdentity::Mssql(identity)));
    let plan = entry.plan.as_ref().unwrap();
    assert_eq!(plan.kind, PlanKind::Estimated);
    assert_eq!(plan.root.est_rows, 100.0);
    assert_eq!(plan.root.act_rows, None);
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::TableValuedParameter);
    assert!(plan.raw.is_none() && plan.statement.is_none());
    assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingActualMeasurements));
    assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingCurrentPrerequisites));
    assert!(!plan.insights.as_ref().unwrap().items.iter().any(|insight| insight.rule.as_str() == "misestimate"));
    let report = serde_json::to_string(&result.report).unwrap();
    assert!(!report.contains("<ShowPlanXML") && !report.contains("SELECT value FROM"));
    assert!(!report.contains("9264"));
}

#[tokio::test]
async fn explicit_hydration_restores_large_native_plans_and_original_tvp_context_without_borrowed_runtime() {
    let (source, records) = object_definition_hydration_evidence();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let reads_before = fixture.recovery_object_reads();
    let preview = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert!(!preview.is_read_complete());
    assert!(preview.records().is_empty());
    assert_eq!(fixture.recovery_object_reads(), reads_before);
    let preview_analysis =
        collected_resources::cached_plans_in(&preview, crate::fixture_admission::fixture_roster()).unwrap();
    assert!(preview_analysis.report.entries.is_empty());
    assert_eq!(preview_analysis.report.sources[0].state, SourceState::Partial);

    let batch = &fixture.range.manifest().batches[0];
    let capture = fixture
        .read_families_with_recovery(
            &[EvidenceFamily::ObjectDefinitions],
            RecoveryPayloadBudget { max_objects: 1, max_bytes: batch.bytes },
        )
        .await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!(capture.metrics().recovery_objects, 1);
    assert_eq!(capture.metrics().recovery_bytes, batch.bytes);
    assert_eq!(fixture.recovery_object_reads() - reads_before, 1);
    let analysis = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.context.records.len(), records.len());
    assert_eq!(analysis.report.entries.len(), records.len());
    assert_eq!(analysis.report.sources[0].state, SourceState::Collected);
    assert_eq!(records.len(), 2);

    let mut expected_cartesian = [false, true].into_iter();
    let mut expected_inputs = [RelationalInputKind::TableValuedParameter, RelationalInputKind::Unknown].into_iter();
    for record in records {
        let native_definition = definition(&record);
        let expected = ExportedRecord::new(&source, capture.capture(), record.clone()).unwrap();
        assert_eq!(analysis.context.records.iter().filter(|row| row.row == expected).count(), 1);
        let entry = analysis.report.entries.iter().find(|entry| entry.definition_key == native_definition.key).unwrap();
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
        )) = &native_definition.fact
        else {
            panic!()
        };
        assert_eq!(entry.definition_version, native_definition.version);
        assert_eq!(entry.identity, Some(CachedPlanIdentity::Mssql(native.context.identity.clone())));
        let DefinitionPayload::Available { text, .. } = &native.estimated_plan.payload else { panic!() };
        assert!(text.len() > 1024);
        assert!(native.module_parameters.is_some());

        {
            let direct =
                crate::capture_fixtures::mssql_plan_capture::parse_cached_definition(native, capture.source()).unwrap();
            let direct_insights = {
                let plan: &culprit_portable_roster::BuiltinPlan = &direct;
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
                let view = culprit_portable_roster::PlanView::resolve(plan, &roster).unwrap();
                culprit_core::analysis::plan_presentation::insights_in(
                    culprit_core::analysis::plan_presentation::PlanInput::from_view(view),
                )
                .unwrap()
                .items
            };
            let plan = entry.plan.as_ref().unwrap();
            assert_eq!(plan.kind, PlanKind::Estimated);
            assert!(plan.nodes().iter().all(|node| node.act_rows.is_none() && node.act_executions.is_none()));
            let inputs = plan
                .nodes()
                .iter()
                .filter_map(|node| node.facts().relational_input.map(|input| input.qualified_kind()))
                .collect::<Vec<_>>();
            let expected_kind = expected_inputs.next().unwrap();
            assert_eq!(inputs, [expected_kind]);
            assert_eq!(plan.facts().elapsed_ms, None);
            assert_eq!(plan.facts().last_run_at, None);
            assert!(!plan.props.contains_key("CachedExecutions"));
            assert!(plan.raw.is_none() && plan.statement.is_none());
            let insights = &plan.insights.as_ref().unwrap().items;
            let cartesian = expected_cartesian.next().unwrap();
            assert_eq!(
                direct
                    .nodes()
                    .iter()
                    .any(|node| node.warnings.contains(&culprit_model::plan::PlanWarning::NoJoinPredicate)),
                cartesian
            );
            assert_eq!(
                plan.nodes()
                    .iter()
                    .any(|node| node.warnings.contains(&culprit_model::plan::PlanWarning::NoJoinPredicate)),
                cartesian
            );
            if cartesian {
                let expected =
                    direct_insights.iter().find(|insight| insight.rule.as_str() == "no-join-predicate").unwrap();
                let observed = insights.iter().find(|insight| insight.rule.as_str() == "no-join-predicate").unwrap();
                assert_eq!(observed.nodes, expected.nodes);
                assert_eq!(observed.detail, expected.detail);
            } else {
                assert!(!insights.iter().any(|insight| insight.rule.as_str() == "no-join-predicate"));
            }
            assert_eq!(
                entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnknownRelationalInput),
                expected_kind == RelationalInputKind::Unknown
            );
            assert!(!insights.iter().any(|insight| insight.rule.as_str() == "misestimate"));
            assert!(insights.iter().all(|insight| insight.fix_sql.is_none()));
            assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingActualMeasurements));
            assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingCurrentPrerequisites));
        }
    }
    let report = serde_json::to_string(&analysis.report).unwrap();
    assert!(
        !report.contains("<ShowPlanXML") && !report.contains("SELECT r.value") && !report.contains("SELECT value FROM")
    );
    assert!(!report.contains("9264"));
}

#[tokio::test]
async fn a_join_namespace_cannot_be_reconstructed_from_an_authenticated_capture_target() {
    let (original_source, original_records) = object_definition_hydration_evidence();
    let original_key = definition(&original_records[1]).key.clone();
    for evidence in [
        "original",
        "other-capture-database",
        "capture-database-of-the-plan",
        "missing-native-database",
        "missing-module",
    ] {
        let mut source = original_source.clone();
        let mut records = original_records.clone();
        if matches!(evidence, "other-capture-database" | "capture-database-of-the-plan") {
            let CollectionTarget::Database(database) = &mut source.target else { panic!() };
            database.database =
                if evidence == "capture-database-of-the-plan" { "db" } else { "other-captured-database" }.into();
        }
        replace_fact(&mut records[1], |fact| {
            let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
            )) = fact
            else {
                panic!()
            };
            if evidence == "missing-module" {
                native.module_parameters = None;
            } else if evidence == "missing-native-database" {
                let DefinitionPayload::Available { text, .. } = &native.estimated_plan.payload else { panic!() };
                let changed = text.replace("Database=\"[db]\"", "");
                assert_ne!(&changed, text, "the counterexample must change the original native namespace");
                native.estimated_plan = payload(&changed);
            }
        });
        assert_eq!(definition(&records[1]).key, original_key);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let reads_before = fixture.recovery_object_reads();
        let batch = &fixture.range.manifest().batches[0];
        let capture = fixture
            .read_families_with_recovery(
                &[EvidenceFamily::ObjectDefinitions],
                RecoveryPayloadBudget { max_objects: 1, max_bytes: batch.bytes },
            )
            .await;
        assert!(capture.is_read_complete(), "{evidence}: {:?}", capture.gaps());
        assert_eq!(capture.metrics().recovery_objects, 1);
        assert_eq!(fixture.recovery_object_reads() - reads_before, 1);
        let analysis =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.report.sources[0].state, SourceState::Collected);
        let entry = analysis.report.entries.iter().find(|entry| entry.definition_key == original_key).unwrap();
        let plan = entry.plan.as_ref().unwrap();
        assert_eq!(
            plan.root.children[0].facts().relational_input.unwrap().qualified_kind(),
            RelationalInputKind::Unknown,
            "a stored plan does not say which database its statement ran in: {evidence}"
        );
        assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnknownRelationalInput));
        assert!(plan.root.warnings.contains(&culprit_model::plan::PlanWarning::NoJoinPredicate));
        let insights = &plan.insights.as_ref().unwrap().items;
        assert!(insights.iter().any(|insight| insight.rule.as_str() == "no-join-predicate"));
        assert!(!insights.iter().any(|insight| insight.rule.as_str() == "misestimate"));
        assert!(plan.nodes().iter().all(|node| node.act_rows.is_none() && node.act_executions.is_none()));
        assert!(plan.raw.is_none() && plan.statement.is_none());
        let original = ExportedRecord::new(&source, capture.capture(), records[1].clone()).unwrap();
        assert!(analysis.context.records.iter().any(|row| row.row == original));
        let direct_key = &definition(&records[0]).key;
        let direct = analysis.report.entries.iter().find(|entry| &entry.definition_key == direct_key).unwrap();
        assert_eq!(
            direct.plan.as_ref().unwrap().root.facts().relational_input.unwrap().qualified_kind(),
            RelationalInputKind::TableValuedParameter,
            "independent direct-module proof remains valid: {evidence}"
        );
    }
}

#[tokio::test]
async fn retained_native_input_proofs_restore_exact_archived_join_kinds_and_independent_warnings() {
    let mut originals = std::collections::BTreeSet::new();
    let mut chained_originals = 0;
    for (source, records) in object_definition_bound_join_evidence() {
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let reads_before = fixture.recovery_object_reads();
        let preview = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        assert!(preview.records().is_empty() && !preview.is_read_complete());
        let batch = &fixture.range.manifest().batches[0];
        let capture = fixture
            .read_families_with_recovery(
                &[EvidenceFamily::ObjectDefinitions],
                RecoveryPayloadBudget { max_objects: 1, max_bytes: batch.bytes },
            )
            .await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        assert_eq!(capture.metrics().recovery_objects, 1);
        assert_eq!(fixture.recovery_object_reads() - reads_before, 1);
        let result =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records[0].row.record, records[0]);
        let [entry] = result.report.entries.as_slice() else { panic!() };
        let plan = entry.plan.as_ref().unwrap();
        let statement = match &definition(&records[0]).fact {
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(native),
            )) => {
                assert!(originals.insert(native.relational_input_proof.as_ref().unwrap().input_sha256.clone()));
                assert_eq!(native.statement_executions, Some(Counter::new(9_007_199_254_740_993)));
                assert_eq!(plan.kind, PlanKind::Actual);
                assert_eq!(plan.root.children[0].facts().access_rows.unwrap().actual_total, Some(20000.0));
                assert_eq!(plan.root.children[0].act_rows, Some(10000.0));
                assert!(
                    plan.root.children[0].facts().scan_completion.as_ref().unwrap().is_single_completed_serial_scan()
                );
                assert_eq!(plan.root.act_rows, None);
                assert_eq!(plan.root.children[1].act_rows, None);
                assert_eq!(plan.facts().last_run_at, None);
                assert_eq!(plan.facts().elapsed_ms, None);
                &native.statement
            }
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
            )) => {
                assert!(originals.insert(native.relational_input_proof.as_ref().unwrap().input_sha256.clone()));
                assert_eq!(plan.kind, PlanKind::Estimated);
                assert!(plan.nodes().iter().all(|node| node.act_rows.is_none()));
                &native.statement
            }
            _ => panic!(),
        };
        let DefinitionPayload::Available { text, .. } = &statement.payload else { panic!("original statement") };
        assert!(!text.contains("9264"), "native SQL literals are removed from the retained statement body");
        if text.starts_with("WITH seed AS") {
            chained_originals += 1;
            assert!(text.contains("input AS (SELECT p.value FROM seed AS p)"));
            assert!(text.contains("FROM input AS d"));
        }
        assert_join_proof_explanation(plan, entry);
    }
    assert_eq!(
        originals.len(),
        6,
        "cached and retained direct/derived/two-CTE statements keep distinct original proofs"
    );
    assert_eq!(chained_originals, 2, "both archived chain populations must reach the fresh native parser");
}

fn assert_join_proof_explanation(plan: &culprit_portable_roster::BuiltinPlan, entry: &culprit_core::CachedPlanEntry) {
    assert_eq!(plan.root.children[0].facts().table_alias.as_deref(), Some("r"));
    assert_eq!(
        plan.root.children[0].facts().relational_input.unwrap().qualified_kind(),
        RelationalInputKind::TableValuedParameter
    );
    assert!(!entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnknownRelationalInput));
    assert!(plan.root.warnings.contains(&culprit_model::plan::PlanWarning::NoJoinPredicate));
    let insights = &plan.insights.as_ref().unwrap().items;
    assert!(insights.iter().any(|insight| insight.rule.as_str() == "no-join-predicate"));
    let completion =
        culprit_model::t!("insight.relational_input.completed_input_counts", estimated = "100", actual = "20K");
    assert!(insights.iter().all(|insight| !insight.detail.contains(&completion) && insight.fix_sql.is_none()));
    assert!(plan.raw.is_none() && plan.statement.is_none());
    assert!(!plan.props.contains_key("CachedExecutions"));
    let report = serde_json::to_string(entry).unwrap();
    assert!(!report.contains("private-cache-machine-canary") && !report.contains("private-cache-instance-canary"));
}

#[tokio::test]
async fn omitted_proof_stays_unknown_while_a_false_self_consistent_node_proof_is_an_integrity_error() {
    for (source, original) in object_definition_bound_join_evidence() {
        for wrong_node in [false, true] {
            let mut records = original.clone();
            replace_fact(&mut records[0], |fact| match fact {
                ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
                )) => {
                    let mut bindings = native.relational_input_proof.take().unwrap().bindings;
                    if wrong_node {
                        bindings[0].node_id = 999;
                        native.relational_input_proof =
                            Some(bind_cached_relational_inputs(&source, native, bindings).unwrap());
                    }
                }
                ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(native),
                )) => {
                    let mut bindings = native.relational_input_proof.take().unwrap().bindings;
                    if wrong_node {
                        bindings[0].node_id = 999;
                        native.relational_input_proof =
                            Some(bind_retained_relational_inputs(&source, native, bindings).unwrap());
                    }
                }
                _ => panic!(),
            });
            let fixture = Fixture::new(source.clone(), records).await;
            let batch = &fixture.range.manifest().batches[0];
            let capture = fixture
                .read_families_with_recovery(
                    &[EvidenceFamily::ObjectDefinitions],
                    RecoveryPayloadBudget { max_objects: 1, max_bytes: batch.bytes },
                )
                .await;
            if wrong_node {
                let error = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster())
                    .unwrap_err();
                assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
            } else {
                let analysis =
                    collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
                let entry = &analysis.report.entries[0];
                let plan = entry.plan.as_ref().unwrap();
                assert_eq!(
                    plan.root.children[0].facts().relational_input.unwrap().qualified_kind(),
                    RelationalInputKind::Unknown
                );
                assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnknownRelationalInput));
                assert!(
                    plan.insights
                        .as_ref()
                        .unwrap()
                        .items
                        .iter()
                        .any(|insight| insight.rule.as_str() == "no-join-predicate")
                );
            }
        }
    }
}

#[tokio::test]
async fn retained_actual_rows_never_borrow_the_cached_modules_kind_or_execution_population() {
    // Read the positive cached module first; a later retained capture must not consult it.
    let (source, rows) = case(0);
    let cached = Fixture::new(source, rows).await;
    let capture = cached.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert!(
        collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster())
            .unwrap()
            .report
            .entries
            .iter()
            .any(|entry| entry.plan.is_some())
    );
    let (source, rows) = case(1);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    let result = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
    let [entry] = result.report.entries.as_slice() else { panic!("one exact retained definition") };
    let plan = entry.plan.as_ref().unwrap();
    assert_eq!(plan.kind, PlanKind::Actual);
    assert_eq!(plan.root.act_rows, Some(10000.0));
    assert_eq!(plan.root.act_executions, Some(1.0));
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::Unknown);
    assert_eq!(plan.facts().last_run_at, None);
    assert_eq!(plan.facts().elapsed_ms, None);
    assert!(!entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingActualMeasurements));
    assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnknownRelationalInput));
    assert!(serde_json::to_string(&result.context.records).unwrap().contains("9007199254740993"));
    assert!(!serde_json::to_string(&result.report).unwrap().contains("9007199254740993"));
}

#[tokio::test]
async fn retained_input_completion_survives_authenticated_hydration_and_requires_its_own_native_proof() {
    for evidence in ["complete", "unfinished", "unknown-module", "unavailable-statement"] {
        let (source, mut records) = object_definition_retained_input_evidence();
        replace_fact(&mut records[0], |fact| {
            let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(native),
            )) = fact
            else {
                panic!()
            };
            match evidence {
                "unfinished" => {
                    let DefinitionPayload::Available { text, .. } = &native.batch_plan.payload else { panic!() };
                    native.batch_plan = payload(&text.replace("ActualEndOfScans=\"1\"", "ActualEndOfScans=\"0\""));
                }
                "unknown-module" => native.module_parameters = None,
                "unavailable-statement" => {
                    native.statement.payload =
                        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
                }
                _ => {}
            }
        });
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(native),
        )) = &definition(&records[0]).fact
        else {
            panic!()
        };
        let direct = crate::capture_fixtures::mssql_plan_capture::parse_retained_definition(native, &source).unwrap();
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let preview = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        assert!(!preview.is_read_complete());
        assert!(preview.records().is_empty());
        let capture = fixture
            .read_families_with_recovery(
                &[EvidenceFamily::ObjectDefinitions],
                RecoveryPayloadBudget { max_objects: 1, max_bytes: fixture.range.manifest().batches[0].bytes },
            )
            .await;
        assert!(capture.is_read_complete(), "{evidence}: {:?}", capture.gaps());
        let result =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), 1);
        assert_eq!(result.context.records[0].row.record, records[0]);
        let [entry] = result.report.entries.as_slice() else { panic!("one retained definition") };
        let plan = entry.plan.as_ref().unwrap();
        assert_eq!(plan.kind, PlanKind::Actual);
        assert_eq!(plan.root.facts(), direct.root.facts());
        assert_eq!(plan.root.act_rows, Some(1000.0));
        assert_eq!(plan.root.facts().access_rows.unwrap().actual_total, Some(10_000.0));
        assert_eq!(plan.facts().last_run_at, None);
        assert_eq!(plan.facts().elapsed_ms, None);
        let expected_kind = if matches!(evidence, "unknown-module" | "unavailable-statement") {
            RelationalInputKind::Unknown
        } else {
            RelationalInputKind::TableValuedParameter
        };
        assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), expected_kind, "{evidence}");
        let completion =
            culprit_model::t!("insight.relational_input.completed_input_counts", estimated = "100", actual = "10K");
        let insights = &plan.insights.as_ref().unwrap().items;
        assert_eq!(
            insights.iter().any(|insight| insight.detail.contains(&completion)),
            evidence == "complete",
            "{evidence}"
        );
        assert!(insights.iter().all(|insight| insight.fix_sql.is_none()));
        assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingCurrentPrerequisites));
        assert!(plan.raw.is_none() && plan.statement.is_none());
        let report = serde_json::to_string(&result.report).unwrap();
        assert!(!report.contains("<ShowPlanXML") && !report.contains("SELECT value FROM") && !report.contains("9264"));
        assert!(!report.contains("9007199254740993"));
    }
}

#[tokio::test]
async fn generic_definitions_preserve_unsupported_rows_and_native_counters_without_fake_actual_rows() {
    for index in [2, 3] {
        let (source, records) = case(index);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let result =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        assert_eq!(result.report.entries.len(), records.len());
        assert_eq!(result.context.records.len(), records.len());
        for record in records {
            let native = definition(&record);
            let entry = result.report.entries.iter().find(|entry| entry.definition_key == native.key).unwrap();
            assert_eq!(entry.definition_version, native.version);
            match &native.fact {
                ObjectDefinitionFact::RetainedPlan(plan) => {
                    assert_eq!(entry.identity, Some(CachedPlanIdentity::Native(plan.definition.identity.clone())));
                    if source.target.engine() == engine_ids::POSTGRES {
                        let derived = entry.plan.as_ref().unwrap();
                        assert_eq!(derived.kind, PlanKind::Estimated);
                        assert!(derived.raw.is_none() && derived.statement.is_none());
                        assert_eq!(derived.root.act_rows, None);
                    } else {
                        assert!(entry.plan.is_none());
                        assert!(!entry.limitations.is_empty());
                    }
                }
                _ => {
                    assert!(entry.plan.is_none());
                    assert!(
                        entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnsupportedDefinition)
                    );
                }
            }
            let export = ExportedRecord::new(&source, capture.capture(), record).unwrap();
            assert_eq!(result.context.records.iter().filter(|record| record.row == export).count(), 1);
        }
        assert!(!serde_json::to_string(&result.report).unwrap().contains("9007199254740993"));
    }
}

#[tokio::test]
async fn authenticated_yugabyte_node_cache_uses_the_native_parser_and_keeps_independent_counter_scope() {
    let yugabyte_payload_roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    let yugabyte_payload_owner = yugabyte_payload_roster.require(&engine_ids::YUGABYTE).unwrap();
    let (mut source, records) = case(2);
    let CollectionTarget::Database(database) = &mut source.target else { panic!("selected database") };
    database.engine = engine_ids::YUGABYTE;
    let node = "native-node-1";
    let native_source = "yb_pg_stat_plans";
    source.source = format!("ysql-{native_source}-{node}");
    let SourceObservation::Snapshot { snapshot: state, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    state.records = 1;
    state.sources = vec![StateSourceCoverage::collected(native_source.into(), 1)];
    let ObjectDefinitionFact::RetainedPlan(mut native) = definition(&records[1]).fact.clone() else { panic!() };
    native.definition.identity = NativePlanIdentity {
        plan_id: "11".into(),
        query: NativeQueryIdentity {
            query_id: "42".into(),
            qualifiers: [
                ("node".into(), node.into()),
                ("database_oid".into(), "7".into()),
                ("userid".into(), "10".into()),
            ]
            .into(),
        },
        qualifiers: [("node".into(), node.into()), ("cache".into(), native_source.into())].into(),
    };
    native.definition.id = native.definition.identity.definition_id(&source).unwrap();
    native.definition.query_definition_id = None;
    native.definition.native_properties = [("cache".into(), native_source.into())].into();
    native.definition.plan = culprit_plans::redact::plan_in(
        include_str!("../../../engines/yugabyte/provider/tests/data/qpm.json"),
        yugabyte_payload_owner.plan_policy(),
    );
    native.counters.identity = NativeIdentity::new(&native.definition.id).qualified("node", node);
    native.counters.scope = MeasurementScope::Node;
    native.counters.counters = vec![NativeCounterSample {
        nature: CounterNature::Cumulative,
        ..NativeCounterSample::gauge(
            "executions",
            9_007_199_254_740_993,
            CounterUnit::Count,
            MeasurementScope::Node,
            native_source,
            "calls",
        )
    }];
    for (name, measured) in [("mean_ms", 3.25), ("max_ms", 250.0)] {
        let mut counter =
            NativeCounterSample::gauge(name, 0, CounterUnit::Milliseconds, MeasurementScope::Node, native_source, name);
        counter.value = MeasurementValue::Real(measured);
        native.counters.counters.push(counter);
    }
    native.counters.properties = [("cache-lifetime".into(), "independent".into())].into();
    let expected = native.as_ref().clone();
    let record = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(native_source.into(), ObjectDefinitionFact::RetainedPlan(native)).unwrap(),
    );
    let fixture = Fixture::new(source, vec![record]).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let result = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
    let [entry] = result.report.entries.as_slice() else { panic!("one native node-cache definition") };
    assert_eq!(entry.identity, Some(CachedPlanIdentity::Native(expected.definition.identity.clone())));
    {
        let plan = entry.plan.as_ref().unwrap();
        assert_eq!(plan.engine, engine_ids::YUGABYTE);
        assert_eq!(plan.kind, PlanKind::Estimated);
        assert!(plan.facts().estimated_cost_unavailable);
        assert!(plan.nodes().iter().all(|node| node.facts().estimated_rows_unavailable));
        assert!(plan.root.act_rows.is_none() && plan.facts().elapsed_ms.is_none());
    }
    let [record] = result.context.records.as_slice() else { panic!() };
    let ObjectDefinitionFact::RetainedPlan(raw) = &definition(&record.row.record).fact else { panic!() };
    assert_eq!(raw.counters, expected.counters);
    assert_eq!(raw.counters.scope, MeasurementScope::Node);
    assert_eq!(raw.counters.identity.qualifiers["node"], node);
    assert_eq!(raw.counters.counters[0].value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(raw.counters.counters[0].reset, culprit_model::time::ResetMarker::Unknown);
    assert_eq!(raw.first_used, expected.first_used);
    assert_eq!(raw.last_used, expected.last_used);
    assert!(!serde_json::to_string(&result.report).unwrap().contains("9007199254740993"));
}

#[tokio::test]
async fn native_payload_availability_coverage_and_exact_empty_reads_remain_distinct() {
    for index in [0, 5, 6, 7] {
        let (source, records) = case(index);
        let expected = source.observation.snapshot().unwrap().sources[0].state;
        let expected_len = records.len();
        let fixture = Fixture::new(source, records).await;
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        let result =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        assert_eq!(result.report.sources[0].state, expected);
        assert_eq!(result.report.entries.len(), expected_len);
        assert!(result.context.read_gaps.is_empty());
        assert_eq!(result.report.title.source(), Some(&culprit_model::message!("engine.cached_plans.title")));
        assert!(result.report.summary.source().is_some());
        assert_eq!(
            result.report.summary,
            culprit_model::t!("engine.cached_plans.summary", count = culprit_model::format::count(expected_len as f64))
        );
        assert!(result.report.limitations.iter().all(|text| text.source().is_some()));
        let wire = serde_json::to_value(&result.report).unwrap();
        assert_eq!(wire["title"], result.report.title.as_str());
        assert_eq!(wire["summary"], result.report.summary.as_str());
        assert!(wire["limitations"].as_array().unwrap().iter().all(serde_json::Value::is_string));
        for entry in &result.report.entries {
            if entry.limitations.iter().any(|limit| {
                matches!(
                    limit.reason,
                    CachedPlanLimit::PayloadUnavailable {
                        payload: CachedPlanPayload::EstimatedPlan | CachedPlanPayload::RetainedPlan,
                        ..
                    }
                )
            }) {
                assert!(entry.plan.is_none());
                assert!(!entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnusablePlan));
            }
        }
        if index == 0 {
            assert!(result.report.entries.iter().any(|entry| entry.limitations.iter().any(|limit| {
                limit.reason
                    == CachedPlanLimit::PayloadUnavailable {
                        payload: CachedPlanPayload::EstimatedPlan,
                        reason: PayloadUnavailable::Restricted,
                    }
            })));
            assert!(result.report.entries.iter().any(|entry| entry.limitations.iter().any(|limit| {
                limit.reason
                    == CachedPlanLimit::PayloadUnavailable {
                        payload: CachedPlanPayload::Statement,
                        reason: PayloadUnavailable::Oversized,
                    }
            })));
        }
    }
}

#[tokio::test]
async fn malformed_mismatched_and_ambiguous_xml_remain_native_rows_with_typed_limitations() {
    let (source, rows) = case(0);
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(original),
    )) = &definition(&rows[0]).fact
    else {
        panic!()
    };
    let DefinitionPayload::Available { text: xml, .. } = &original.estimated_plan.payload else { panic!() };
    let start = xml.find("<StmtSimple").unwrap();
    let end = xml.find("</StmtSimple>").unwrap() + "</StmtSimple>".len();
    let duplicated = xml.replacen("</Statements>", &format!("{}</Statements>", &xml[start..end]), 1);
    for (xml, expected) in [
        (
            "<ShowPlanXML><broken>".to_owned(),
            CachedPlanLimit::PayloadUnavailable {
                payload: CachedPlanPayload::EstimatedPlan,
                reason: PayloadUnavailable::RedactionFailed,
            },
        ),
        (xml.replace("0x0123456789ABCDEF", "0xFEDCBA9876543210"), CachedPlanLimit::UnusablePlan),
        (duplicated, CachedPlanLimit::UnusablePlan),
    ] {
        let mut rows = rows.clone();
        replace_fact(&mut rows[0], |fact| {
            let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
            )) = fact
            else {
                panic!()
            };
            native.estimated_plan = payload(&xml);
        });
        let key = definition(&rows[0]).key.clone();
        let fixture = Fixture::new(source.clone(), rows).await;
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        let result =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        let entry = result.report.entries.iter().find(|entry| entry.definition_key == key).unwrap();
        assert!(entry.plan.is_none());
        assert!(entry.identity.is_some());
        assert!(entry.limitations.iter().any(|limit| limit.reason == expected), "{:?}", entry.limitations);
        assert_eq!(result.context.records.len(), 3);
    }
}

#[tokio::test]
async fn missing_rows_and_publication_are_read_gaps_without_a_healthy_plan_verdict() {
    for unpublished in [false, true] {
        let (source, rows) = case(0);
        let fixture = Fixture::new(source, rows).await;
        if unpublished {
            fixture.unpublish();
        } else {
            fixture.remove_first_row(TelemetryStream::ObjectDefinitions);
        }
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        let result =
            collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
        assert!(!result.context.read_gaps.is_empty());
        assert_eq!(result.report.sources[0].state, SourceState::Partial);
        assert_eq!(result.context.source.observation.snapshot().unwrap().sources[0].state, SourceState::Collected);
        if unpublished {
            assert!(result.report.entries.is_empty());
            assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::NotPublished));
        }
    }
}

#[tokio::test]
async fn missing_payloads_do_not_let_cached_and_retained_statements_exchange_sources() {
    let (cache, cached) = case(0);
    let (retention, retained) = case(1);
    let roster = crate::fixture_admission::fixture_roster();
    let replay = |source: &CollectionDescription, row: &TelemetryRecord| {
        collected_resources::explain_cached_plan_original_in(source, definition(row), roster)
    };
    let restricted = replay(&cache, &cached[1]).unwrap();
    assert!(matches!(restricted.identity, Some(CachedPlanIdentity::Mssql(_))));
    assert!(restricted.plan.is_none());
    assert!(restricted.limitations.iter().any(|limitation| matches!(
        limitation.reason,
        CachedPlanLimit::PayloadUnavailable {
            payload: CachedPlanPayload::EstimatedPlan,
            reason: PayloadUnavailable::Restricted,
        }
    )));
    assert!(replay(&retention, &retained[0]).unwrap().plan.is_some());
    for (source, rows, foreign) in [(&cache, &cached, &retained[0]), (&retention, &retained, &cached[1])] {
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        rows[0].validate_retained_native_row(source).unwrap();
        assert!(ExportedRecord::new(source, capture.capture(), foreign.clone()).is_err());
        assert!(foreign.validate_retained_native_row(source).is_err());
        assert!(replay(source, foreign).is_err());
    }
}

#[tokio::test]
async fn an_unsupported_companion_statement_still_has_to_belong_to_its_original_capture() {
    let (source, rows) = case(2);
    let roster = crate::fixture_admission::fixture_roster();
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    let replay =
        |row: &TelemetryRecord| collected_resources::explain_cached_plan_original_in(&source, definition(row), roster);
    let original = &rows[0];
    let entry = replay(original).unwrap();
    assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnsupportedDefinition));
    assert!(ExportedRecord::new(&source, capture.capture(), original.clone()).is_ok());
    original.validate_retained_native_row(&source).unwrap();

    let mut foreign = original.clone();
    replace_fact(&mut foreign, |fact| {
        let ObjectDefinitionFact::Statement(statement) = fact else { panic!() };
        statement.identity.query_id.push_str("-other");
    });
    assert!(definition(&foreign).is_valid(), "authentic wrapper and version");
    assert!(ExportedRecord::new(&source, capture.capture(), foreign.clone()).is_err());
    assert!(foreign.validate_retained_native_row(&source).is_err());
    assert!(replay(&foreign).is_err(), "unsupported is not an authenticated foreign statement");
}

#[tokio::test]
async fn native_definition_keys_and_versions_cannot_be_resealed_after_substitution() {
    let roster = crate::fixture_admission::fixture_roster();
    for (source, rows) in [case(0), case(1), case(2)] {
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        for row in &rows {
            let original = definition(row);
            let exported = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            let disclosed = definition(&exported.record);
            assert!(disclosed.is_valid());
            assert_eq!(disclosed.version, culprit_protocol::capture_digest(&disclosed.fact).unwrap());
            assert_eq!(ExportedRecord::new(&source, capture.capture(), exported.record.clone()).unwrap(), exported);

            let mut foreign_key = original.clone();
            foreign_key.key = culprit_model::plan::digest(b"another-definition-key");
            let mut foreign_version = original.clone();
            foreign_version.version = culprit_model::plan::digest(b"another-definition-version").into();
            for changed in [foreign_key, foreign_version] {
                assert!(!changed.is_valid());
                assert!(collected_resources::explain_cached_plan_original_in(&source, &changed, roster).is_err());
                assert!(
                    ExportedRecord::new(&source, capture.capture(), TelemetryRecord::ObjectDefinition(changed))
                        .is_err()
                );
            }
        }
    }
}

#[tokio::test]
async fn cached_and_retained_explanations_reject_retagged_native_catalog_rows() {
    use crate::capture_fixtures::mssql_schema_catalogs::{MssqlSchemaCatalogCase, mssql_schema_catalog_evidence};
    let catalogs = mssql_schema_catalog_evidence(MssqlSchemaCatalogCase::Exact);
    let roster = crate::fixture_admission::fixture_roster();
    let mut accepted = Vec::new();
    for (source, rows) in [case(0), case(1)] {
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
        let replay = |row: &TelemetryRecord| {
            collected_resources::explain_cached_plan_original_in(&source, definition(row), roster)
        };
        let original = &rows[0];
        assert!(replay(original).unwrap().identity.is_some());
        let plan_source = &definition(original).source;
        for (catalog, definitions) in &catalogs {
            let native = &definitions[0];
            native.validate_retained_native_row(catalog).unwrap();
            let foreign = TelemetryRecord::ObjectDefinition(
                ObjectDefinitionRecord::new(plan_source.clone(), definition(native).fact.clone()).unwrap(),
            );
            assert!(definition(&foreign).is_valid());
            assert!(ExportedRecord::new(&source, capture.capture(), foreign.clone()).is_err());
            assert!(foreign.validate_retained_native_row(&source).is_err());
            if replay(&foreign).is_ok() {
                accepted.push((source.observation.snapshot_dataset(), catalog.observation.snapshot_dataset()));
            }
        }
    }
    assert!(accepted.is_empty(), "plan replay accepted foreign catalog datasets {accepted:?}");
}

#[tokio::test]
async fn generic_retained_plans_cannot_claim_the_cached_statement_dataset_even_with_matching_ids() {
    let (source, rows) = case(0);
    let roster = crate::fixture_admission::fixture_roster();
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    let replay =
        |row: &TelemetryRecord| collected_resources::explain_cached_plan_original_in(&source, definition(row), roster);
    let export = |row: &TelemetryRecord| ExportedRecord::new(&source, capture.capture(), row.clone());
    let original = &rows[0];
    assert!(replay(original).is_ok());
    export(original).unwrap();
    original.validate_retained_native_row(&source).unwrap();

    let (_, generic) = case(3);
    let ObjectDefinitionFact::RetainedPlan(mut retained) = definition(&generic[1]).fact.clone() else { panic!() };
    let plan = &mut retained.definition;
    plan.id = plan.identity.definition_id(&source).unwrap();
    plan.query_definition_id = Some(plan.identity.query.definition_id(&source).unwrap());
    retained.counters.identity.id = plan.id.clone();
    plan.require_source(&source).unwrap();
    let foreign = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(definition(original).source.clone(), ObjectDefinitionFact::RetainedPlan(retained))
            .unwrap(),
    );
    let refused =
        (export(&foreign).is_err(), foreign.validate_retained_native_row(&source).is_err(), replay(&foreign).is_err());
    assert_eq!(refused, (true, true, true), "a matching native identity cannot change the producer's dataset");
}

#[tokio::test]
async fn a_retained_plan_cannot_claim_another_querys_definition_at_export_or_replay() {
    let (source, rows) = case(2);
    let roster = crate::fixture_admission::fixture_roster();
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    let replay =
        |row: &TelemetryRecord| collected_resources::explain_cached_plan_original_in(&source, definition(row), roster);
    let export = |row: &TelemetryRecord| ExportedRecord::new(&source, capture.capture(), row.clone());
    let original = &rows[1];
    let ObjectDefinitionFact::RetainedPlan(plan) = &definition(original).fact else { panic!() };
    assert_eq!(
        plan.definition.query_definition_id,
        Some(plan.definition.identity.query.definition_id(&source).unwrap())
    );
    assert!(replay(original).unwrap().identity.is_some());
    export(original).unwrap();

    let mut unlinked = original.clone();
    replace_fact(&mut unlinked, |fact| {
        let ObjectDefinitionFact::RetainedPlan(plan) = fact else { panic!() };
        plan.definition.query_definition_id = None;
    });
    assert!(replay(&unlinked).unwrap().identity.is_some());
    export(&unlinked).unwrap();

    let mut foreign = original.clone();
    replace_fact(&mut foreign, |fact| {
        let ObjectDefinitionFact::RetainedPlan(plan) = fact else { panic!() };
        let mut other = plan.definition.identity.query.clone();
        other.query_id.push_str("-other");
        plan.definition.query_definition_id = Some(other.definition_id(&source).unwrap());
    });
    assert!(definition(&foreign).is_valid(), "the wrapped version digest is authentic");
    assert!(foreign.validate_retained_native_row(&source).is_err());
    let refused = (export(&foreign).is_err(), replay(&foreign).is_err());
    assert_eq!(refused, (true, true), "a matching plan id cannot authenticate an unrelated query parent");
}

#[tokio::test]
async fn wrong_dataset_subject_and_foreign_generic_definition_scope_are_rejected() {
    let (source, rows) = case(6);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(
        collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).is_err(),
        "object definitions were not selected"
    );

    let (mut source, rows) = case(0);
    let SourceObservation::Snapshot { snapshot: state, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    state.dataset = SnapshotDataset::Objects;
    let roster = crate::fixture_admission::fixture_roster();
    for row in &rows {
        assert!(ExportedRecord::new(&source, capture.capture(), row.clone()).is_err());
        assert!(row.validate_retained_native_row(&source).is_err());
        assert!(collected_resources::explain_cached_plan_original_in(&source, definition(row), roster).is_err());
    }

    let (mut empty, rows) = case(6);
    let SourceObservation::Snapshot { snapshot, .. } = &mut empty.observation else { panic!() };
    snapshot.dataset = SnapshotDataset::Objects;
    let fixture = Fixture::new(empty, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert!(collected_resources::cached_plans_in(&capture, roster).is_err());

    let (mut source, rows) = case(6);
    source.target = memory_failure_evidence().0.target;
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert!(collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).is_err());

    let (source, mut rows) = case(2);
    let fixture = Fixture::new(source.clone(), rows.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    replace_fact(&mut rows[1], |fact| {
        let ObjectDefinitionFact::RetainedPlan(native) = fact else { panic!() };
        native.definition.id = "b".repeat(64);
        native.counters.identity.id = native.definition.id.clone();
    });
    assert!(definition(&rows[1]).is_valid());
    assert!(ExportedRecord::new(&source, capture.capture(), rows[1].clone()).is_err());
    assert!(rows[1].validate_retained_native_row(&source).is_err());
    assert!(
        collected_resources::explain_cached_plan_original_in(
            &source,
            definition(&rows[1]),
            crate::fixture_admission::fixture_roster()
        )
        .is_err()
    );
}

#[tokio::test]
async fn missing_current_metadata_withholds_optimizer_requested_index_sql_without_erasing_advice() {
    let (source, mut rows) = case(0);
    replace_fact(&mut rows[0], |fact| {
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
        )) = fact
        else {
            panic!()
        };
        let DefinitionPayload::Available { text, .. } = &native.estimated_plan.payload else { panic!() };
        let missing = r#"<MissingIndexes><MissingIndexGroup Impact="99"><MissingIndex Database="[db]" Schema="[dbo]" Table="[items]"><ColumnGroup Usage="EQUALITY"><Column Name="[value]" /></ColumnGroup></MissingIndex></MissingIndexGroup></MissingIndexes>"#;
        native.estimated_plan = payload(&text.replace("</QueryPlan>", &format!("{missing}</QueryPlan>")));
    });
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
    )) = &definition(&rows[0]).fact
    else {
        panic!()
    };
    let key = definition(&rows[0]).key.clone();
    let direct = crate::capture_fixtures::mssql_plan_capture::parse_cached_definition(native, &source).unwrap();
    assert!(
        {
            let plan: &culprit_portable_roster::BuiltinPlan = &direct;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
            let view = culprit_portable_roster::PlanView::resolve(plan, &roster).unwrap();
            culprit_core::analysis::plan_presentation::insights_in(
                culprit_core::analysis::plan_presentation::PlanInput::from_view(view),
            )
            .unwrap()
            .items
        }
        .iter()
        .any(|insight| insight.fix_sql.is_some())
    );
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    let result = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
    let entry = result.report.entries.iter().find(|entry| entry.definition_key == key).unwrap();
    let insights = &entry.plan.as_ref().unwrap().insights.as_ref().unwrap().items;
    assert!(insights.iter().any(|insight| insight.rule.as_str() == "missing-index-hint"));
    assert!(insights.iter().all(|insight| insight.fix_sql.is_none()));
    assert!(insights.iter().any(|insight| !insight.fix.is_empty()));
    assert!(entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::MissingCurrentPrerequisites));
}

#[tokio::test]
async fn retained_native_parsing_does_not_require_a_database_provider() {
    let (source, rows) = case(0);
    let key = definition(&rows[0]).key.clone();
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    let result = collected_resources::cached_plans_in(&capture, crate::fixture_admission::fixture_roster()).unwrap();
    let entry = result.report.entries.iter().find(|entry| entry.definition_key == key).unwrap();
    let plan = entry.plan.as_ref().expect("the authenticated original uses the always-available pure parser");
    assert_eq!(plan.engine, engine_ids::MSSQL);
    assert_eq!(plan.kind, PlanKind::Estimated);
    assert!(!plan.nodes().is_empty());
    assert!(!entry.limitations.iter().any(|limit| limit.reason == CachedPlanLimit::UnusablePlan));
    assert_eq!(result.context.records.len(), 3);
}
