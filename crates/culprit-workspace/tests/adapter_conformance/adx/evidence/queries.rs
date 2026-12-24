use super::*;
use culprit_model::{
    error_detail::DeliveryProblem,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::StatementOrigin,
};
use culprit_protocol::TelemetryStream;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;

const FAMILIES: &[EvidenceFamily] = &[
    EvidenceFamily::QueryDefinitions,
    EvidenceFamily::PlanDefinitions,
    EvidenceFamily::QueryRuntime,
    EvidenceFamily::QueryWaits,
];

fn versioned_definitions(engine: culprit_model::EngineId) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use culprit_protocol::QueryHistoryDescription;

    let (mut source, mut records) = crate::capture_fixtures::queries::query_wait_fragments_for(engine);
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history
        .native_properties
        .insert(QueryHistoryDescription::DEFINITION_MODE.into(), QueryHistoryDescription::VERSIONED_DEFINITIONS.into());
    let sql = format!("SELECT {}id FROM orders WHERE token = 'private-archive-literal'", "customer_id,".repeat(3500));
    let plan = if source.target.engine() == culprit_portable_roster::engine_ids::MSSQL {
        let columns = r#"<ColumnReference Table="[orders]" Column="[customer_id]" />"#.repeat(750);
        format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM orders WHERE token = 'private-archive-literal'" StatementType="SELECT"><QueryPlan><RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan"><OutputList>{columns}</OutputList><TableScan><Object Table="[orders]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
        )
    } else {
        json!({"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Output":vec!["customer_id";3000],
            "Filter":"(token = 'private-archive-literal')"}})
        .to_string()
    };
    let TelemetryRecord::QueryDefinition(row) = &mut records[0] else { panic!() };
    row.source_text_bytes = Some(sql.len().to_string());
    row.sql = DefinitionPayload::for_native_display(sql);
    let TelemetryRecord::PlanDefinition(row) = &mut records[1] else { panic!() };
    row.source_text_bytes = Some(plan.len().to_string());
    row.plan = DefinitionPayload::for_native_display(plan);
    (source, records)
}

#[tokio::test]
async fn versioned_sql_and_plans_read_back_complete_and_redacted_with_recovery_disconnected() {
    use culprit_portable_roster::engine_ids;

    let families = [EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions];
    for engine in [engine_ids::MSSQL, engine_ids::POSTGRES] {
        let (source, records) = versioned_definitions(engine);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opens = fixture.recovery.object_reads.load(std::sync::atomic::Ordering::SeqCst);
        fixture.reply_families(&families, 1);
        let result = fixture.reader().read_capture(&fixture.range, &families, budget(), None).await.unwrap();
        assert!(result.is_read_complete(), "{:?}", result.gaps());
        assert_eq!(result.records().len(), families.len());
        assert_eq!(result.metrics().recovery_objects, 0);
        let mut expanded = 0;
        for expected in records.into_iter().take(2) {
            let expected = ExportedRecord::new(&source, result.capture(), expected).unwrap();
            let actual = result.records().iter().find(|row| row.row().record_id == expected.record_id).unwrap();
            assert_eq!(actual.row(), &expected);
            let payload = actual.row().record.definition_payloads().next().unwrap().payload;
            let DefinitionPayload::Available { text, .. } = payload else { panic!("missing body") };
            assert!(text.len() > 1024);
            assert!(!text.contains("private-archive-literal"));
            expanded += text.len() as u64;
        }
        assert!(result.metrics().response_bytes < expanded);
        assert_eq!(result.metrics().expanded_bytes, expanded);
        let bound = expanded - 1;
        fixture.reply_families(&families, 1);
        let error = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &families,
                EvidenceReadBudget { page_bytes: bound as u32, max_bytes: bound, ..budget() },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
        assert_eq!(fixture.recovery.object_reads.load(std::sync::atomic::Ordering::SeqCst), opens);
    }
}

#[tokio::test]
async fn a_workload_plan_link_reopens_just_its_verified_adx_definition_without_blob() {
    use crate::capture_fixtures::window as history_fixture;
    use culprit_portable_roster::engine_ids::MSSQL;
    use culprit_protocol::{CollectionTarget, QueryHistoryDescription};

    let (mut source, mut records) = history_fixture::case(6, Some("orders-generation"));
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.engine = MSSQL;
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history
        .native_properties
        .insert(QueryHistoryDescription::DEFINITION_MODE.into(), QueryHistoryDescription::VERSIONED_DEFINITIONS.into());
    let (_, definitions) = versioned_definitions(MSSQL);
    let TelemetryRecord::PlanDefinition(definition) = &definitions[1] else { panic!() };
    for row in &mut records {
        if let TelemetryRecord::PlanDefinition(plan) = row {
            plan.plan = definition.plan.clone();
            plan.source_text_bytes.clone_from(&definition.source_text_bytes);
        }
    }
    history_fixture::rebind(&source, &mut records);
    let SourceObservation::QueryHistory(history) = &source.observation else { panic!() };
    let window = culprit_protocol::PublishedResourceWindow {
        from: history.interval.from.clone(),
        until: history.interval.until.clone(),
    };
    let fixture = Fixture::new(source, records).await;
    let opens = fixture.recovery.object_reads.load(std::sync::atomic::Ordering::SeqCst);
    fixture.reply_families(FAMILIES, budget().page_rows as usize);
    let result = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap();
    let mut analysis = culprit_core::retained_synthesis::collected_evidence::analyze_window_with_in(
        &[&result],
        &window,
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
        &|| Ok(()),
    )
    .unwrap();
    analysis.defer_referenced_plans();
    let section = &analysis.sections[0];
    let workload = section.analysis.workload.as_ref().unwrap();
    let query = workload.queries.iter().find(|query| query.plan_id.is_some()).unwrap();
    assert!(query.plan.is_none());
    let reference = &section.plan_references[query.plan_id.as_ref().unwrap()];
    let rows = fixture.rows_for(EvidenceFamily::PlanDefinitions);
    fixture.replies(vec![vec![rows[reference.row_ordinal as usize].clone()]]);
    let selected =
        fixture.reader().read_records(&fixture.range, std::slice::from_ref(reference), budget(), None).await.unwrap();
    assert!(selected.is_selection_complete());
    assert_eq!(selected.metrics().returned_rows, 1);
    let actual = selected.selected(reference).unwrap().unwrap().row();
    let TelemetryRecord::PlanDefinition(plan) = &actual.record else { panic!() };
    let DefinitionPayload::Available { text, .. } = &plan.plan else { panic!() };
    assert!(text.contains("ShowPlanXML"));
    assert!(!text.contains("private-archive-literal"));
    assert_eq!(Some(&plan.identity), query.native_plan_identity.as_ref());
    assert_eq!(fixture.recovery.object_reads.load(std::sync::atomic::Ordering::SeqCst), opens);
}

#[tokio::test]
async fn explicit_native_cohorts_preserve_every_definition_fragment_and_population_boundary() {
    for (case, source, records) in crate::capture_fixtures::query_cohorts::query_cohort_evidence_cases() {
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        fixture.reply_families(FAMILIES, 1);
        let capture = fixture
            .reader()
            .read_capture(&fixture.range, FAMILIES, EvidenceReadBudget { page_rows: 1, ..budget() }, None)
            .await
            .unwrap();
        crate::capture_fixtures::query_cohorts::assert_query_cohort_capture(&capture, &source, &records);
        assert_eq!(capture.metrics().pages as usize, records.len(), "{case:?}");
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
    }
}

#[tokio::test]
async fn changing_or_removing_a_native_cohort_cannot_pass_the_original_row_receipt() {
    for family in [EvidenceFamily::QueryRuntime, EvidenceFamily::QueryWaits] {
        let (source, records) = crate::capture_fixtures::query_cohorts::query_cohort_evidence(
            crate::capture_fixtures::query_cohorts::QueryCohortCase::PlanVariation,
        );
        let fixture = Fixture::new(source, records).await;
        let schema = fixture.catalog.get(family.stream()).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "NativeCohort").unwrap();
        let original = fixture.rows_for(family);
        let mut cohort: Value = serde_json::from_str(original[0][column].as_str().unwrap()).unwrap();
        cohort["qualifiers"]["replica_group_id"] = json!("1");
        for changed in [json!(serde_json::to_string(&cohort).unwrap()), Value::Null] {
            let mut rows = original.clone();
            rows[0][column] = changed;
            fixture.replies(vec![rows]);
            let error = fixture.reader().read_capture(&fixture.range, &[family], budget(), None).await.unwrap_err();
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        }
    }
}

#[tokio::test]
async fn native_variant_metadata_round_trips_without_requiring_or_synthesizing_parent_runtime() {
    let (source, records) = crate::capture_fixtures::queries::query_variant_evidence();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    fixture.reply_families(FAMILIES, 250);
    let captured = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap();
    assert!(captured.is_read_complete(), "{:?}", captured.gaps());
    assert_eq!(captured.records().len(), records.len());
    for expected in &records {
        let expected = ExportedRecord::new(&source, captured.capture(), expected.clone()).unwrap();
        assert!(captured.records().iter().any(|row| row.row() == &expected));
    }
    let definitions = captured
        .records()
        .iter()
        .filter_map(|row| match &row.row().record {
            TelemetryRecord::QueryDefinition(query) => Some(query),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    let family = definitions[0].variant_family.as_ref().unwrap();
    assert_eq!(family.variant, definitions[0].identity);
    assert_ne!(family.parent, family.variant);
    assert_eq!(family.dispatcher.query, family.parent);
}

#[tokio::test]
async fn changed_variant_parent_dispatcher_or_incarnation_fails_the_original_projection_proof() {
    let (source, records) = crate::capture_fixtures::queries::query_variant_evidence();
    let fixture = Fixture::new(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::QueryDefinitions).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "QueryVariantFamily").unwrap();
    for pointer in
        ["/variant/qualifiers/context", "/parent/query_id", "/dispatcher/plan_id", "/dispatcher/qualifiers/generation"]
    {
        let mut rows = fixture.rows_for(EvidenceFamily::QueryDefinitions);
        let mut family: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
        *family.pointer_mut(pointer).unwrap() = json!("another-native-incarnation");
        rows[0][column] = json!(serde_json::to_string(&family).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::QueryDefinitions], budget(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn temporary_space_average_or_page_unit_tampering_fails_the_original_committed_proof() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = Fixture::new(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::QueryRuntime).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "Metrics").unwrap();
    for (pointer, replacement) in [("/2/average", json!(99.0)), ("/2/unit/bytes_per_page", json!(8192))] {
        let mut rows = fixture.rows_for(EvidenceFamily::QueryRuntime);
        let mut metrics: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
        *metrics.pointer_mut(pointer).unwrap() = replacement;
        rows[0][column] = json!(serde_json::to_string(&metrics).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::QueryRuntime], budget(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn query_reads_preserve_exact_references_outcomes_metrics_scope_and_redacted_text() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    fixture.reply_families(FAMILIES, 1);
    let result = fixture
        .reader()
        .read_capture(&fixture.range, FAMILIES, EvidenceReadBudget { page_rows: 1, ..budget() }, None)
        .await
        .unwrap();
    assert!(result.is_read_complete());
    assert_eq!(result.source(), &source);
    assert_eq!(result.metrics().pages, records.len() as u32);
    assert_eq!(result.records().len(), records.len());
    for expected in records {
        let expected = ExportedRecord::new(&source, result.capture(), expected).unwrap();
        let actual = result.records().iter().find(|record| record.row().record_id == expected.record_id).unwrap();
        assert_eq!(actual.row(), &expected);
    }
    for record in result.records() {
        if let TelemetryRecord::QueryRuntime(runtime) = &record.row().record {
            let space = runtime.metric(&RuntimeMetricKey::TemporaryStorage).unwrap();
            assert_eq!(space.unit, RuntimeMetricUnit::Pages { bytes_per_page: 16384 });
            assert_eq!(space.average, Some(1.25));
            assert_eq!(runtime.executions, culprit_model::Counter::new(9_007_199_254_740_993));
        }
    }
    let query = result
        .records()
        .iter()
        .find_map(|record| match &record.row().record {
            TelemetryRecord::QueryDefinition(query) => Some(query),
            _ => None,
        })
        .unwrap();
    let DefinitionPayload::Available { text, .. } = &query.sql else { panic!("redacted SQL") };
    assert!(!text.contains("fixture-private-literal"));
    assert!(!text.contains("9264"));
    let requests = fixture.query.requests.lock().unwrap();
    assert!(requests.iter().all(|request| request.byte_limit <= budget().page_bytes as usize));
    assert!(requests.iter().all(|request| !request.text.contains(&fixture.range.manifest().range_id)));
    assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
}

#[tokio::test]
async fn missing_query_definition_is_not_replaced_by_identical_sql_from_another_native_context() {
    let (source, mut records) = crate::capture_fixtures::queries::query_evidence();
    let TelemetryRecord::QueryDefinition(original) = &records[0] else { panic!() };
    let mut decoy = original.clone();
    decoy.identity.qualifiers.insert("userid".into(), "18".into());
    decoy.id = decoy.identity.definition_id(&source).unwrap();
    let original_id = original.id.clone();
    records.push(TelemetryRecord::QueryDefinition(decoy));
    let fixture = Fixture::new(source, records).await;
    let mut queries = fixture.rows_for(EvidenceFamily::QueryDefinitions);
    queries.remove(0);
    fixture.replies(vec![
        queries,
        fixture.rows_for(EvidenceFamily::PlanDefinitions),
        fixture.rows_for(EvidenceFamily::QueryRuntime),
        fixture.rows_for(EvidenceFamily::QueryWaits),
    ]);
    let result = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap();
    assert!(!result.is_read_complete());
    assert_eq!(result.gaps().len(), 1);
    assert_eq!(result.gaps()[0].stream, Some(TelemetryStream::QueryDefinitions));
    assert_eq!(result.gaps()[0].row_ordinal, Some(1));
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::MissingRows);
    for record in result.records() {
        match &record.row().record {
            TelemetryRecord::PlanDefinition(plan) => assert_eq!(plan.query_definition_id, Some(original_id.clone())),
            TelemetryRecord::QueryRuntime(runtime) => {
                assert_eq!(runtime.key.references.query.as_ref().unwrap().definition_id, Some(original_id.clone()));
            }
            _ => (),
        }
    }
}

#[tokio::test]
async fn changed_plan_parent_identity_or_source_scope_fails_against_the_committed_native_closure() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = Fixture::new(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::PlanDefinitions).unwrap();
    for column_name in ["QueryDefinitionId", "NativeIdentity", "ResourceId"] {
        let column = schema.columns().iter().position(|column| column.name == column_name).unwrap();
        let mut plans = fixture.rows_for(EvidenceFamily::PlanDefinitions);
        plans[0][column] = match column_name {
            "NativeIdentity" => {
                let mut identity: Value = serde_json::from_str(plans[0][column].as_str().unwrap()).unwrap();
                identity["query"]["qualifiers"]["userid"] = json!("18");
                json!(serde_json::to_string(&identity).unwrap())
            }
            _ => json!(digest(b"another-native-scope-or-parent")),
        };
        fixture.replies(vec![fixture.rows_for(EvidenceFamily::QueryDefinitions), plans]);
        let error = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn conflicting_sql_with_the_same_definition_id_and_native_hash_is_rejected() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = Fixture::new(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::QueryDefinitions).unwrap();
    let column = schema.columns().iter().position(|column| column.name == "DefinitionPayloads").unwrap();
    let mut queries = fixture.rows_for(EvidenceFamily::QueryDefinitions);
    let mut conflict = queries[0].clone();
    let mut payloads: Value = serde_json::from_str(conflict[column].as_str().unwrap()).unwrap();
    payloads[0]["preview"] = json!("SELECT another_column FROM another_table");
    payloads[0]["bytes"] = json!(payloads[0]["preview"].as_str().unwrap().len());
    payloads[0]["sha256"] = json!(digest(payloads[0]["preview"].as_str().unwrap().as_bytes()));
    conflict[column] = json!(serde_json::to_string(&payloads).unwrap());
    queries.push(conflict);
    fixture.replies(vec![queries]);
    let error = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn truncated_sql_and_plan_payloads_remain_explicit_recovery_gaps_with_references_intact() {
    for large_sql in [true, false] {
        let (source, mut records) = crate::capture_fixtures::queries::query_evidence();
        let id = source.target.engine();
        let owner = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap().require(&id).unwrap();
        let (record, stream) = if large_sql {
            let TelemetryRecord::QueryDefinition(query) = &mut records[0] else { panic!() };
            query.sql = DefinitionPayload::sql_with_grammar(
                &format!("SELECT {}last_column FROM public.orders", "column_name,".repeat(200)),
                owner.grammar(),
            );
            (0, TelemetryStream::QueryDefinitions)
        } else {
            let TelemetryRecord::PlanDefinition(plan) = &mut records[1] else { panic!() };
            plan.plan = culprit_plans::redact::plan_in(
                &json!({"Plan":{"Node Type":"Append","Plans":vec![json!({"Node Type":"Seq Scan"});100]}}).to_string(),
                owner.plan_policy(),
            );
            (1, TelemetryStream::PlanDefinitions)
        };
        let expected_id =
            ExportedRecord::new(&source, &crate::capture_fixtures::fixture().0.capture, records[record].clone())
                .unwrap()
                .record_id;
        let fixture = Fixture::new(source, records).await;
        fixture.reply_families(FAMILIES, 250);
        let result = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap();
        assert!(!result.is_read_complete());
        assert_eq!(result.gaps().len(), 1);
        assert_eq!(result.gaps()[0].stream, Some(stream));
        assert_eq!(result.gaps()[0].reason, EvidenceGapReason::DetailInRecovery);
        assert!(result.records().iter().all(|record| record.row().record_id != expected_id));
        assert!(result.records().iter().any(|record| matches!(record.row().record, TelemetryRecord::QueryRuntime(_))));
    }
}

#[tokio::test]
async fn native_unavailable_payloads_are_preserved_as_source_facts_without_inventing_read_gaps() {
    let (source, mut records) = crate::capture_fixtures::queries::query_evidence();
    let TelemetryRecord::QueryDefinition(query) = &mut records[0] else { panic!() };
    query.sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    query.origin = StatementOrigin::CulpritMonitoring;
    query.monitoring_template_id = Some(digest(b"native-monitoring-template"));
    let TelemetryRecord::PlanDefinition(plan) = &mut records[1] else { panic!() };
    plan.plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted };
    let fixture = Fixture::new(source, records).await;
    fixture.reply_families(FAMILIES, 250);
    let result = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap();
    assert!(result.is_read_complete());
    for record in result.records() {
        match &record.row().record {
            TelemetryRecord::QueryDefinition(query) => {
                assert_eq!(query.origin, StatementOrigin::CulpritMonitoring);
                assert_eq!(query.monitoring_template_id, Some(digest(b"native-monitoring-template")));
                assert_eq!(query.sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted })
            }
            TelemetryRecord::PlanDefinition(plan) => {
                assert_eq!(plan.plan, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted })
            }
            _ => (),
        }
    }
}

#[tokio::test]
async fn verified_timestamp_rounding_never_becomes_an_exact_runtime_measurement() {
    let (source, mut records) = crate::capture_fixtures::queries::query_evidence();
    let TelemetryRecord::QueryRuntime(runtime) = &mut records[2] else { panic!() };
    runtime.first_execution_at = Some("2020-01-01T06:00:00.123456001Z".into());
    let fixture = Fixture::new(source, records).await;
    fixture.reply_families(FAMILIES, 250);
    let result = fixture.reader().read_capture(&fixture.range, FAMILIES, budget(), None).await.unwrap();
    assert!(!result.is_read_complete());
    assert_eq!(result.gaps().len(), 1);
    assert_eq!(result.gaps()[0].stream, Some(TelemetryStream::QueryRuntime));
    assert_eq!(result.gaps()[0].reason, EvidenceGapReason::NativeRepresentationRequired);
}

#[tokio::test]
async fn all_declared_families_are_admitted_and_absent_families_remain_explicit() {
    let (source, records) = crate::capture_fixtures::queries::query_evidence();
    let fixture = Fixture::new(source, records).await;
    fixture.reply_families(EvidenceFamily::ALL, 250);
    let result = fixture.reader().read_capture(&fixture.range, EvidenceFamily::ALL, budget(), None).await.unwrap();
    assert_eq!(result.families(), EvidenceFamily::ALL);
    assert_eq!(result.records().len(), 6);
    let absent = EvidenceFamily::ALL
        .iter()
        .map(|family| family.stream())
        .filter(|stream| !fixture.range.manifest().batches.iter().any(|batch| batch.stream == *stream))
        .collect::<Vec<_>>();
    assert_eq!(result.gaps().len(), absent.len());
    assert!(absent.into_iter().all(|stream| result.gaps().iter().any(|gap| gap.stream == Some(stream))));
    assert!(result.gaps().iter().all(|gap| gap.reason == EvidenceGapReason::FamilyNotCaptured));
}

#[tokio::test]
async fn changed_wait_last_deviation_or_native_descriptions_cannot_pass_the_original_projection_receipt() {
    let (source, records) = crate::capture_fixtures::queries::query_wait_fragment_evidence();
    let fixture = Fixture::new(source, records).await;
    let schema = fixture.catalog.get(TelemetryStream::QueryWaits).unwrap();
    let original = fixture.rows_for(EvidenceFamily::QueryWaits);
    for (name, changed) in [
        ("LastWait", json!(serde_json::to_string(&json!({"kind":"integer","value":"7"})).unwrap())),
        ("WaitStandardDeviation", json!(99.25)),
        ("WaitCategoryDescription", json!("Different native category")),
        ("ExecutionOutcomeDescription", Value::Null),
    ] {
        let column = schema.columns().iter().position(|column| column.name == name).unwrap();
        let mut rows = original.clone();
        rows[0][column] = changed;
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::QueryWaits], budget(), None)
            .await
            .unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{name}"
        );
    }
}

#[tokio::test]
async fn nullable_runtime_means_keep_exact_bigint_endpoints_counts_and_native_read_operation_units() {
    for missing in [false, true] {
        let (source, records) = crate::capture_fixtures::queries::query_runtime_fragment_evidence(missing);
        let expected =
            records.iter().filter(|row| matches!(row, TelemetryRecord::QueryRuntime(_))).cloned().collect::<Vec<_>>();
        let fixture = Fixture::new(source.clone(), records).await;
        fixture.reply_families(&[EvidenceFamily::QueryRuntime], 1);
        let capture = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::QueryRuntime],
                EvidenceReadBudget { page_rows: 1, ..budget() },
                None,
            )
            .await
            .unwrap();
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        assert_eq!(capture.records().len(), 2);
        for row in &expected {
            let exported = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(capture.records().iter().any(|actual| actual.row() == &exported));
        }
        let TelemetryRecord::QueryRuntime(first) = &capture.records()[0].row().record else { panic!() };
        let duration = first.metric(&RuntimeMetricKey::Duration).unwrap();
        assert_eq!(duration.average.is_none(), missing);
        assert!(
            matches!(&duration.last,Some(MeasurementValue::Integer(value)) if value.get() == 9_007_199_254_740_993)
        );
        let schema = fixture.catalog.get(TelemetryStream::QueryRuntime).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "Metrics").unwrap();
        let mut rows = fixture.rows_for(EvidenceFamily::QueryRuntime);
        let mut metrics: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
        metrics[0]["last"]["value"] = json!("9007199254740992");
        rows[0][column] = json!(serde_json::to_string(&metrics).unwrap());
        fixture.replies(vec![rows]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::QueryRuntime], EvidenceReadBudget::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}
