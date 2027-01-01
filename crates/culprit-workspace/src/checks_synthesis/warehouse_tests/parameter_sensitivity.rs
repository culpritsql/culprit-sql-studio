//! Canonical warehouse originals exercise Track 6.1 parameter sensitivity, healthy PSP variants,
//! competing causes, recycled incarnations and Query Store compilation follow-ups into Gold.

use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use culprit_model::Counter;
use culprit_mssql::plan_cache::definitions::scope::bind_retained_parameter_context;
use culprit_mssql::plan_cache::definitions::{MssqlCachedPayload, MssqlRetainedPlanDefinition};

use super::*;
use crate::capture_fixtures::{
    failing_hours::failing_statement,
    object_definitions::{
        parameters::{ParameterEvidenceCase, parameter_evidence},
        tvp_loops::TvpLoopCase,
    },
    query_cohorts::{QueryCohortCase, query_cohort_evidence},
    query_compilation_followup::{
        QueryCompilationFollowupCase, query_compilation_followup_original, query_compilation_followup_result,
    },
    relational_input_question::relational_input_question_fixture,
};
use culprit_core::evidence::EvidenceCapture;
use culprit_model::plan::digest;
use culprit_model::{
    Severity,
    finding::{Actionability, FindingRuntimeVariation},
    plan::facts::{
        PlanParameter, PlanParameterComparison, PlanParameterContext, PlanParameterIssue, PlanParameterUse,
        PlanParameterUseKind, PlanParameterValueState,
    },
};
use culprit_model::{
    coverage::StateSourceCoverage,
    derived_diagnosis::{DerivedAttributionStatus, DerivedOutputCoverage},
    plan::DefinitionPayload,
    t,
    time::SourceContinuity,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_plans::{ScenarioKind, plan_compare::NativeRuntimeInputRelation};
use culprit_portable_roster::engine_ids;
use culprit_protocol::EvidenceGapReason;
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticEvidenceRef, SourcePartition, SourceReadHeader};

fn reference(capture: &EvidenceCapture, position: usize) -> DiagnosticEvidenceRef {
    capture.verified_original().unwrap().reference(position).unwrap()
}

async fn seal(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    family: EvidenceFamily,
    from: &str,
    until: &str,
) -> (Warehouse, EvidenceCapture) {
    let warehouse =
        Warehouse::open(ReadOnlyFixture::capture_at(source, rows, sequence, from, until).await, false).await;
    let capture = match family {
        EvidenceFamily::ObjectDefinitions => hydrate(&warehouse, family, EvidenceGapReason::DetailInRecovery).await,
        EvidenceFamily::OperationalSamples => {
            hydrate(&warehouse, family, EvidenceGapReason::NativeRepresentationRequired).await
        }
        _ => warehouse.read(&[family]).await,
    };
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    (warehouse, capture)
}

async fn hydrate(warehouse: &Warehouse, family: EvidenceFamily, _expected_gap: EvidenceGapReason) -> EvidenceCapture {
    let projection = warehouse.read(&[family]).await;
    if projection.is_read_complete() {
        return projection;
    }
    let bytes: u64 = warehouse
        .range
        .manifest()
        .batches
        .iter()
        .filter(|batch| batch.stream == family.stream())
        .map(|batch| batch.bytes)
        .sum();
    let objects =
        warehouse.range.manifest().batches.iter().filter(|batch| batch.stream == family.stream()).count() as u32;
    warehouse
        .read_with_native_payloads(
            &[family],
            RecoveryPayloadBudget { max_objects: objects.max(1), max_bytes: bytes.max(1) },
        )
        .await
        .unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScalarCase {
    CachedLookup,
    SelectiveScan,
    EqualIntegerValues,
    Evidence(ParameterEvidenceCase),
    IncarnationChanged,
    NotObserved,
}

fn scalar_lookup_xml(sql: &str) -> String {
    format!(
        r#"<ShowPlanXML Version="1.539" Build="16.0.1000.6" xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementId="1" StatementText="{sql}" StatementType="SELECT" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="15" RetrievedFromCache="true"><QueryPlan>
<ParameterList><ColumnReference Column="@customer" ParameterDataType="int" ParameterCompiledValue="(2)" ParameterRuntimeValue="(1)"/></ParameterList>
<RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join" Parallel="false" EstimateRows="1" EstimatedTotalSubtreeCost="15">
  <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="payload"/></OutputList>
  <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="5000" ActualExecutions="1"/></RunTimeInformation>
  <NestedLoops Optimized="false" WithUnorderedPrefetch="true">
    <OuterReferences><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="id"/></OuterReferences>
    <RelOp NodeId="1" PhysicalOp="Index Seek" LogicalOp="Index Seek" Parallel="false" EstimateRows="1" EstimatedRowsRead="1" EstimatedTotalSubtreeCost="1">
      <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="id"/></OutputList>
      <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="5000" ActualRowsRead="5000" ActualExecutions="1"/></RunTimeInformation>
      <IndexScan Ordered="true"><Object Database="[app]" Schema="[dbo]" Table="[orders]" Index="[ix_orders_customer]" Alias="[o]" IndexKind="NonClustered"/>
        <SeekPredicates><SeekPredicateNew><SeekKeys><Prefix ScanType="EQ"><RangeColumns><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="customer"/></RangeColumns><RangeExpressions><ScalarOperator ScalarString="[@customer]"><Identifier><ColumnReference Column="@customer"/></Identifier></ScalarOperator></RangeExpressions></Prefix></SeekKeys></SeekPredicateNew></SeekPredicates>
      </IndexScan>
    </RelOp>
    <RelOp NodeId="2" PhysicalOp="Key Lookup" LogicalOp="Key Lookup" Parallel="false" EstimateRows="1" EstimatedTotalSubtreeCost="14">
      <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="payload"/></OutputList>
      <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="5000" ActualExecutions="5000" ActualLogicalReads="15000"/></RunTimeInformation>
      <IndexScan Lookup="true" Ordered="true"><Object Database="[app]" Schema="[dbo]" Table="[orders]" Index="[pk_orders]" Alias="[o]" IndexKind="Clustered"/>
        <SeekPredicates><SeekPredicateNew><SeekKeys><Prefix ScanType="EQ"><RangeColumns><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="id"/></RangeColumns><RangeExpressions><ScalarOperator ScalarString="[app].[dbo].[orders].[id] as [o].[id]"><Identifier><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="id"/></Identifier></ScalarOperator></RangeExpressions></Prefix></SeekKeys></SeekPredicateNew></SeekPredicates>
      </IndexScan>
    </RelOp>
  </NestedLoops>
</RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

fn selective_scan_xml(sql: &str) -> String {
    format!(
        r#"<ShowPlanXML Version="1.539" Build="16.0.1000.6" xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementId="1" StatementText="{sql}" StatementType="SELECT" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="25" RetrievedFromCache="true"><QueryPlan>
<ParameterList><ColumnReference Column="@customer" ParameterDataType="int" ParameterCompiledValue="(1)" ParameterRuntimeValue="(2)"/></ParameterList>
<RelOp NodeId="1" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" Parallel="false" EstimateRows="50000" EstimatedRowsRead="50000" EstimatedTotalSubtreeCost="25">
  <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="payload"/></OutputList>
  <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualRowsRead="50000" ActualExecutions="1" ActualLogicalReads="2000"/></RunTimeInformation>
  <IndexScan Ordered="false"><Object Database="[app]" Schema="[dbo]" Table="[orders]" Index="[pk_orders]" Alias="[o]" IndexKind="Clustered"/>
    <Predicate><ScalarOperator ScalarString="[app].[dbo].[orders].[customer] as [o].[customer]=[@customer]"><Compare CompareOp="EQ"><ScalarOperator><Identifier><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="customer"/></Identifier></ScalarOperator><ScalarOperator><Identifier><ColumnReference Column="@customer"/></Identifier></ScalarOperator></Compare></ScalarOperator></Predicate>
  </IndexScan>
</RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

fn build_scalar_retained(
    source: &CollectionDescription,
    template: &MssqlRetainedPlanDefinition,
    case: ScalarCase,
) -> Vec<TelemetryRecord> {
    if case == ScalarCase::NotObserved {
        return vec![];
    }
    let mut retained = match case {
        ScalarCase::Evidence(ev) => {
            let (_, mut rows) = parameter_evidence(ev);
            if rows.is_empty() {
                return vec![];
            }
            let TelemetryRecord::ObjectDefinition(def) = rows.remove(0) else { panic!() };
            let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(mut inner),
            )) = def.fact
            else {
                panic!()
            };
            inner.context = template.context.clone();
            if ev != ParameterEvidenceCase::StatementUnavailable {
                inner.context.source_text_bytes = inner.statement.source_utf16_bytes;
            }
            *inner
        }
        ScalarCase::CachedLookup | ScalarCase::EqualIntegerValues | ScalarCase::IncarnationChanged => {
            let sql = format!(
                "SELECT payload FROM dbo.orders WHERE customer = @customer /* private-9264 {} */",
                "pad ".repeat(120)
            );
            let xml = scalar_lookup_xml(&sql);
            let mut context = template.context.clone();
            context.query_hash = Some("0x0123456789ABCDEF".into());
            context.source_text_bytes = Some(Counter::new(sql.encode_utf16().count() as u64 * 2));
            if case == ScalarCase::IncarnationChanged {
                context.identity.plan_generation = "99".into();
            }
            let equal = case == ScalarCase::EqualIntegerValues;
            let param_ctx = PlanParameterContext {
                retrieved_from_cache: Some(true),
                parameters: vec![PlanParameter {
                    name: Some("@customer".into()),
                    data_type: Some("int".into()),
                    compiled: PlanParameterValueState::Recorded,
                    runtime: PlanParameterValueState::Recorded,
                    comparison: PlanParameterComparison::DifferentRepresentation,
                    integer_values_equal: Some(equal),
                }],
                uses: vec![PlanParameterUse {
                    parameter_index: 0,
                    node_id: 1,
                    kind: PlanParameterUseKind::EqualitySeek,
                }],
                issues: vec![],
            };
            let mut def = MssqlRetainedPlanDefinition {
                context,
                statement: MssqlCachedPayload {
                    payload: DefinitionPayload::sql_with_grammar(
                        &sql,
                        crate::fixture_admission::fixture_engine(engine_ids::MSSQL).grammar(),
                    ),
                    source_utf16_bytes: Some(Counter::new(sql.encode_utf16().count() as u64 * 2)),
                    native_sha256: Some(digest(sql.as_bytes()).into()),
                },
                module_parameters: None,
                current_type_schema: None,
                relational_input_proof: None,
                parameter_context_proof: None,
                statement_executions: Some(Counter::new(50)),
                last_start_without_offset: Some("2020-01-01T11:59:59.003".into()),
                database_last_query_plan_stats: Some(true),
                batch_plan: MssqlCachedPayload {
                    payload: culprit_plans::redact::plan_in(
                        &xml,
                        crate::fixture_admission::fixture_engine(engine_ids::MSSQL).plan_policy(),
                    ),
                    source_utf16_bytes: Some(Counter::new(xml.encode_utf16().count() as u64 * 2)),
                    native_sha256: Some(digest(xml.as_bytes()).into()),
                },
            };
            def.parameter_context_proof = Some(bind_retained_parameter_context(source, &def, param_ctx).unwrap());
            def
        }
        ScalarCase::SelectiveScan => {
            let sql = format!(
                "SELECT payload FROM dbo.orders WHERE customer = @customer /* scan-canary-7711 {} */",
                "pad ".repeat(120)
            );
            let xml = selective_scan_xml(&sql);
            let mut context = template.context.clone();
            context.query_hash = Some("0x0123456789ABCDEF".into());
            context.source_text_bytes = Some(Counter::new(sql.encode_utf16().count() as u64 * 2));
            let param_ctx = PlanParameterContext {
                retrieved_from_cache: Some(true),
                parameters: vec![PlanParameter {
                    name: Some("@customer".into()),
                    data_type: Some("int".into()),
                    compiled: PlanParameterValueState::Recorded,
                    runtime: PlanParameterValueState::Recorded,
                    comparison: PlanParameterComparison::DifferentRepresentation,
                    integer_values_equal: Some(false),
                }],
                uses: vec![],
                issues: vec![PlanParameterIssue::UnsupportedUse],
            };
            let mut def = MssqlRetainedPlanDefinition {
                context,
                statement: MssqlCachedPayload {
                    payload: DefinitionPayload::sql_with_grammar(
                        &sql,
                        crate::fixture_admission::fixture_engine(engine_ids::MSSQL).grammar(),
                    ),
                    source_utf16_bytes: Some(Counter::new(sql.encode_utf16().count() as u64 * 2)),
                    native_sha256: Some(digest(sql.as_bytes()).into()),
                },
                module_parameters: None,
                current_type_schema: None,
                relational_input_proof: None,
                parameter_context_proof: None,
                statement_executions: Some(Counter::new(50)),
                last_start_without_offset: Some("2020-01-01T11:59:59.003".into()),
                database_last_query_plan_stats: Some(true),
                batch_plan: MssqlCachedPayload {
                    payload: culprit_plans::redact::plan_in(
                        &xml,
                        crate::fixture_admission::fixture_engine(engine_ids::MSSQL).plan_policy(),
                    ),
                    source_utf16_bytes: Some(Counter::new(xml.encode_utf16().count() as u64 * 2)),
                    native_sha256: Some(digest(xml.as_bytes()).into()),
                },
            };
            def.parameter_context_proof = Some(bind_retained_parameter_context(source, &def, param_ctx).unwrap());
            def
        }
        ScalarCase::NotObserved => unreachable!(),
    };
    retained.relational_input_proof = None;
    if let Some(proof) = retained.parameter_context_proof.take() {
        retained.parameter_context_proof =
            Some(bind_retained_parameter_context(source, &retained, proof.context).unwrap());
    }
    let record = ObjectDefinitionRecord::new(
        culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE.into(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(Box::new(retained)),
        )),
    )
    .unwrap();
    vec![TelemetryRecord::ObjectDefinition(record)]
}

async fn synthesize_scalar_episode(case: ScalarCase, seq_base: u64) -> DerivedDiagnosis {
    let mut fixture = relational_input_question_fixture(TvpLoopCase::MissingBinding);
    let TelemetryRecord::ObjectDefinition(template_rec) = &fixture.records[0] else { panic!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(template),
    )) = &template_rec.fact
    else {
        panic!()
    };
    let template = (**template).clone();

    let (_, activity) = seal(
        fixture.activity_source,
        vec![fixture.activity_row.record],
        seq_base,
        EvidenceFamily::ActivityObservations,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:00.1Z",
    )
    .await;
    let basis = reference(&activity, 0);
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::FocusedRequest { result }), .. } =
        &mut fixture.work_source.observation
    else {
        panic!()
    };
    result.focus.as_mut().unwrap().parent = basis.clone();
    let (_, work) = seal(
        fixture.work_source,
        vec![fixture.work_row.record],
        seq_base + 1,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:01Z",
        "2020-01-01T12:00:02Z",
    )
    .await;
    let original_episode = fixture.episode.into_history();
    let mut episode = DiagnosticEpisode::start(
        activity.source().diagnostic_scope().unwrap(),
        original_episode.signal,
        original_episode.first_seen_at,
        basis.clone(),
    )
    .unwrap();
    episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: reference(&work, 0) });
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
        &episode,
        work.source(),
        &reference(&work, 0),
        work.records()[0].row(),
    )
    .unwrap()
    .unwrap();

    let mut source = fixture.source;
    let rows = {
        let SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, .. })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        *focus_key = focus.key().unwrap();
        let built = build_scalar_retained(&source, &template, case);
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { .. })),
            scope: Some(_),
        } = &mut source.observation
        else {
            panic!()
        };
        snapshot.records = built.len() as u32;
        let state_complete = case != ScalarCase::Evidence(ParameterEvidenceCase::PartialSource);
        snapshot.sources = vec![if case == ScalarCase::Evidence(ParameterEvidenceCase::SourceUnavailable) {
            StateSourceCoverage::unavailable(
                culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE.into(),
                culprit_model::error::ErrorCode::PermissionDenied,
                None,
            )
        } else {
            StateSourceCoverage::observed(
                culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE.into(),
                built.len() as u32,
                state_complete,
            )
        }];
        if !built.is_empty() {
            // Re-bind proof after final snapshot header adjustment so source scope matches byte-for-byte.
            let mut rows = built;
            let TelemetryRecord::ObjectDefinition(rec) = &mut rows[0] else { panic!() };
            let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(ret),
            )) = &mut rec.fact
            else {
                panic!()
            };
            if let Some(proof) = ret.parameter_context_proof.take() {
                ret.parameter_context_proof =
                    Some(bind_retained_parameter_context(&source, ret, proof.context).unwrap());
            }
            rows[0] = TelemetryRecord::ObjectDefinition(
                ObjectDefinitionRecord::new(rec.source.clone(), rec.fact.clone()).unwrap(),
            );
            rows
        } else {
            built
        }
    };

    let (_, result_cap) = seal(
        source,
        rows,
        seq_base + 2,
        EvidenceFamily::ObjectDefinitions,
        "2020-01-01T12:00:03Z",
        "2020-01-01T12:00:04Z",
    )
    .await;
    let refs = result_cap.records().iter().enumerate().map(|(i, _)| reference(&result_cap, i)).collect::<Vec<_>>();
    let selected = refs.iter().zip(result_cap.records()).map(|(r, row)| (r, row.row())).collect::<Vec<_>>();
    let answer = focus
        .answer_from_originals(
            activity.source(),
            activity.records()[0].row(),
            result_cap.source(),
            &result_cap.verified_original().unwrap().original().clone(),
            &selected,
        )
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::Mssql(MssqlAnswer::RelationalInputs(_))));
    let episode = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap();
    let revision = DiagnosticRevision::between(None, episode, "2020-01-01T12:00:05Z").unwrap().unwrap();
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: activity.source().target.clone(),
        input: basis.capture_ref(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![revision.episode.clone()],
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    let diag_source = CollectionDescription {
        target: activity.source().target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent: basis.capture_ref(),
            step_id: digest(format!("scalar-parameter-step-{seq_base}").as_bytes()),
            analyzed_at: revision.analyzed_at.clone(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(revision.episode.scope.binding_key().unwrap(), revision.episode.scope.clone())].into(),
        }),
    };
    let diag_rows = vec![
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            DIAGNOSTICS_SOURCE,
            revision.id.clone(),
            culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
        )),
        TelemetryRecord::DiagnosticCheckpoint(checkpoint),
    ];
    let (_, diagnostics) = seal(
        diag_source,
        diag_rows,
        seq_base + 3,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:05Z",
        "2020-01-01T12:00:06Z",
    )
    .await;
    policy(false).synthesize_captures(&diagnostics, &[&activity, &work, &result_cap], RECORDED_AT, &display()).unwrap()
}

#[tokio::test]
#[cfg(feature = "mssql")]
async fn small_to_large_and_large_to_small_cached_scalar_plans_reach_gold_as_candidates_with_conditional_remedies() {
    let lookup_out = synthesize_scalar_episode(ScalarCase::CachedLookup, 8_850_000).await;
    lookup_out.validate().unwrap();
    let [incident] = lookup_out.incidents.as_slice() else { panic!() };
    assert_eq!(incident.case.status, DerivedAttributionStatus::CandidatesOnly);
    its_own_plan_is_a_candidate(incident);
    let mech = incident.claimed();
    assert!(mech.contains(&t!("insight.parameter_lookup.limit")));
    assert!(!incident.developer_action.contains(&t!("insight.parameter_lookup.verify")));
    assert!(incident.verification.contains(&t!("insight.parameter_lookup.verify")));
    assert!(
        incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.relational_input_question.execution_limit"))
    );
    let encoded = serde_json::to_string(&lookup_out).unwrap();
    assert!(!encoded.contains("private-9264"));

    let scan_out = synthesize_scalar_episode(ScalarCase::SelectiveScan, 8_850_010).await;
    scan_out.validate().unwrap();
    let [scan_inc] = scan_out.incidents.as_slice() else { panic!() };
    assert_eq!(scan_inc.case.status, DerivedAttributionStatus::CandidatesOnly);
    its_own_plan_is_a_candidate(scan_inc);
    assert!(scan_inc.claimed().contains("Clustered Index Scan"));
    assert!(scan_inc.developer_action.contains(&t!("insight.parameter_context.fix")));
    assert!(!scan_inc.developer_action.contains("INCLUDE"), "large-to-small scan never invents a lookup INCLUDE fix");
    assert!(!serde_json::to_string(&scan_out).unwrap().contains("scan-canary-7711"));

    let seek_out =
        synthesize_scalar_episode(ScalarCase::Evidence(ParameterEvidenceCase::AccessMismatch), 8_850_020).await;
    seek_out.validate().unwrap();
    let [seek_inc] = seek_out.incidents.as_slice() else { panic!() };
    assert_eq!(seek_inc.case.status, DerivedAttributionStatus::CandidatesOnly);
    assert!(seek_inc.developer_action.contains(&t!("insight.parameter_context.access_fix")));
}

#[tokio::test]
async fn healthy_psp_variants_covering_access_and_equal_integers_never_manufacture_parameter_candidates_or_culprits() {
    for (idx, case) in [
        ScalarCase::EqualIntegerValues,
        ScalarCase::Evidence(ParameterEvidenceCase::HealthyNativeVariant),
        ScalarCase::Evidence(ParameterEvidenceCase::AccurateAccess),
        ScalarCase::Evidence(ParameterEvidenceCase::SameRepresentation),
        ScalarCase::Evidence(ParameterEvidenceCase::UnusedDifferentParameter),
        ScalarCase::Evidence(ParameterEvidenceCase::Estimated),
        ScalarCase::Evidence(ParameterEvidenceCase::MissingRuntimeParameter),
    ]
    .into_iter()
    .enumerate()
    {
        let out = synthesize_scalar_episode(case, 8_850_100 + idx as u64 * 10).await;
        out.validate().unwrap();
        let [incident] = out.incidents.as_slice() else { panic!() };
        assert!(incident.others().is_empty(), "healthy/equal/unqualified {case:?} adds no candidate");
        assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished, "{case:?}");
    }

    // Healthy PSP child variants without a dispatcher runtime row and converged plans emit zero parameter findings in Gold.
    for (idx, cohort_case) in
        [QueryCohortCase::HealthyVariantFamily, QueryCohortCase::ConvergedPlans].into_iter().enumerate()
    {
        let (source, records) = query_cohort_evidence(cohort_case);
        let warehouse = Warehouse::open(
            ReadOnlyFixture::capture_at(
                source,
                records,
                8_850_300 + idx as u64,
                "2020-01-01T12:00:00Z",
                "2020-01-01T12:00:05Z",
            )
            .await,
            false,
        )
        .await;
        let capture = warehouse.read(QUERY_FAMILIES).await;
        assert!(capture.is_read_complete());
        let synthesizer = ChecksSynthesizer::new_in(
            Arc::new(culprit_core::analysis::Pipeline::builtin()),
            "psp-healthy-gold-1",
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let diagnosis = synthesizer.synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        diagnosis.validate().unwrap();
        assert_eq!(diagnosis.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
        assert!(
            !diagnosis
                .findings
                .iter()
                .any(|f| matches!(f.finding.check.as_str(), "parameter-sensitive" | "plan-regression")),
            "{cohort_case:?}"
        );
    }
}

#[tokio::test]
async fn a_reopened_compilation_response_proves_its_own_counters_selection_and_coverage_without_runtime_history() {
    use culprit_mssql::source_read::query_compilation::QueryCompilationSelection;

    let basis = query_compilation_followup_original();
    let focus = &basis.focus;
    let (source, records) = query_compilation_followup_result(
        &basis.source,
        &basis.records,
        focus,
        &basis.execution,
        QueryCompilationFollowupCase::Exact,
    );
    let (_, capture) = seal(
        source,
        records,
        8_850_599,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:02Z",
        "2020-01-01T12:00:03Z",
    )
    .await;
    let result = capture.verified_original().unwrap();
    let [row] = result.records() else { panic!("expected exactly the selected native query") };
    let receipt = result.reference(0).unwrap();
    let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(observed)) = focus
        .answer_from_originals(
            &basis.source,
            &basis.original,
            result.source(),
            result.original(),
            &[(&receipt, row.row())],
        )
        .unwrap()
    else {
        panic!("expected QueryCompilation")
    };
    let observed = *observed;
    let collecting = basis
        .episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(focus, SourceReadStageState::Collecting)
        .unwrap();
    let replay = |answer| {
        let episode = collecting
            .transition_source_read(
                focus,
                SourceReadStageState::Answered {
                    answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(Box::new(answer)))),
                },
            )
            .unwrap();
        explanations::IncidentExplanations::new(&[&result])
            .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
    };

    assert!(!replay(observed.clone()).unwrap().explanation.claims.is_empty());
    let mut altered = observed.clone();
    let QueryCompilationSelection::Observed { counters, .. } = &mut altered.selection else { panic!() };
    counters.compilations = Counter::new(counters.compilations.get() * 10);
    assert!(altered.is_valid());
    assert!(replay(altered).is_err(), "a correct native key does not attest a different count");

    let mut omitted = observed.clone();
    omitted.selection = QueryCompilationSelection::NotObserved;
    assert!(replay(omitted).is_err(), "the reopened result contains the exact native query");

    let mut changed = observed.clone();
    changed.selection = QueryCompilationSelection::IncarnationChanged;
    assert!(replay(changed).is_err(), "the reopened query has the original incarnation");

    let mut downgraded = observed;
    downgraded.source_state = culprit_model::SourceState::Partial;
    assert!(replay(downgraded).is_err(), "the native source recorded complete coverage");
}

#[tokio::test]
async fn recycled_incarnations_vanished_plans_and_compilation_followups_preserve_incidents_without_stale_attribution() {
    for (idx, (case, expected_reason)) in [
        (ScalarCase::IncarnationChanged, t!("view.relational_input_question.changed")),
        (ScalarCase::NotObserved, t!("view.relational_input_question.not_observed")),
    ]
    .into_iter()
    .enumerate()
    {
        let out = synthesize_scalar_episode(case, 8_850_400 + idx as u64 * 10).await;
        out.validate().unwrap();
        let [incident] = out.incidents.as_slice() else { panic!() };
        assert!(incident.only(Role::Affected).sql().is_some(), "resolved/transient incident preserves original victim");
        assert!(incident.others().is_empty());
        assert!(incident.entry.reasons.iter().any(|text| text.as_str() == expected_reason));
    }

    let (mut compiled, mut unmatched) = (vec![], vec![]);
    for (idx, case) in QueryCompilationFollowupCase::ALL.iter().copied().enumerate() {
        let seq = 8_850_500 + idx as u64 * 10;
        let orig = query_compilation_followup_original();
        let (_, history_cap) = seal(
            orig.source.clone(),
            orig.records.clone(),
            seq,
            EvidenceFamily::QueryRuntime,
            "2020-01-01T12:00:00Z",
            "2020-01-01T12:00:01Z",
        )
        .await;
        let history_warehouse = Warehouse::open(
            ReadOnlyFixture::capture_at(
                orig.source.clone(),
                orig.records.clone(),
                seq + 1,
                "2020-01-01T12:00:00Z",
                "2020-01-01T12:00:01Z",
            )
            .await,
            false,
        )
        .await;
        let full_history = history_warehouse.read(QUERY_FAMILIES).await;
        drop(history_cap);
        let runtime_pos =
            full_history.records().iter().position(|row| row.row().record == orig.original.record).unwrap();
        let references = (0..full_history.records().len()).map(|at| reference(&full_history, at)).collect::<Vec<_>>();
        let basis = &references[runtime_pos];
        let rows = full_history.records().iter().zip(&references);
        let rows = rows.map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record });
        let episode = failing_statement(full_history.source(), &rows.collect::<Vec<_>>());
        let focus =
            episode.source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().unwrap();
        let execution = SourceReadExecutionScope::from_context(
            focus.question,
            &full_history.source().source_read_context().unwrap(),
        )
        .unwrap();
        let (comp_source, comp_rows) =
            query_compilation_followup_result(full_history.source(), &orig.records, &focus, &execution, case);
        let (_, comp_cap) = seal(
            comp_source,
            comp_rows,
            seq + 2,
            EvidenceFamily::OperationalSamples,
            "2020-01-01T12:00:02Z",
            "2020-01-01T12:00:03Z",
        )
        .await;
        let comp_refs = comp_cap.records().iter().enumerate().map(|(i, _)| reference(&comp_cap, i)).collect::<Vec<_>>();
        let selected = comp_refs
            .iter()
            .zip(comp_cap.records())
            .filter(|(_, r)| focus.retains_result_record(&r.row().record))
            .map(|(r, row)| (r, row.row()))
            .collect::<Vec<_>>();
        let answer = focus
            .answer_from_originals(
                full_history.source(),
                full_history.records()[runtime_pos].row(),
                comp_cap.source(),
                &comp_cap.verified_original().unwrap().original().clone(),
                &selected,
            )
            .unwrap();
        assert!(matches!(answer, SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(_))));
        let answered = episode
            .enroll_source_read(focus.clone())
            .unwrap()
            .transition_source_read(&focus, SourceReadStageState::Collecting)
            .unwrap()
            .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
            .unwrap();
        let revision = DiagnosticRevision::between(None, answered, "2020-01-01T12:00:04Z").unwrap().unwrap();
        let mut checkpoint = DiagnosticCheckpointPart {
            id: String::new(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: full_history.source().target.clone(),
            input: basis.capture_ref(),
            part: 0,
            parts: 1,
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: if revision.episode.retained_in_checkpoint() { vec![revision.episode.clone()] } else { vec![] },
        };
        checkpoint.id = checkpoint.expected_id().unwrap();
        let diag_source = CollectionDescription {
            target: full_history.source().target.clone(),
            partition: SourcePartition::Target,
            source: DIAGNOSTICS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
                refusals: Default::default(),
                controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
                parent: basis.capture_ref(),
                step_id: digest(format!("compilation-followup-step-{seq}").as_bytes()),
                analyzed_at: revision.analyzed_at.clone(),
                records: 1,
                checkpoint_records: 1,
                scope_bindings: [(revision.episode.scope.binding_key().unwrap(), revision.episode.scope.clone())]
                    .into(),
            }),
        };
        let diag_rows = vec![
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                DIAGNOSTICS_SOURCE,
                revision.id.clone(),
                culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
            )),
            TelemetryRecord::DiagnosticCheckpoint(checkpoint),
        ];
        let (_, diag_cap) = seal(
            diag_source,
            diag_rows,
            seq + 3,
            EvidenceFamily::OperationalSamples,
            "2020-01-01T12:00:04Z",
            "2020-01-01T12:00:05Z",
        )
        .await;
        let out =
            policy(false).synthesize_captures(&diag_cap, &[&full_history, &comp_cap], RECORDED_AT, &display()).unwrap();
        out.validate().unwrap();
        let [incident] = out.incidents.as_slice() else { panic!() };
        assert_eq!(incident.with(Role::Affected).len(), 1);
        assert!(incident.others().is_empty(), "{case:?}");
        assert!(incident.original_interval.is_some());
        let claims: std::collections::BTreeSet<_> =
            incident.case.claims.iter().map(|claim| claim.text.text().to_owned()).collect();
        if matches!(case, QueryCompilationFollowupCase::Exact | QueryCompilationFollowupCase::Partial) {
            compiled.push((case, claims));
            assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.compilation.limit.lifetime")));
        } else {
            unmatched.push((case, claims));
        }
    }
    // The hour says how often the statement failed. Only a compilation of the same query adds something to that.
    let [(_, failures), others @ ..] = unmatched.as_slice() else { panic!() };
    assert!(!failures.is_empty());
    for (case, claims) in others {
        assert_eq!(claims, failures, "changed/missing/unavailable {case:?} attaches no foreign entry");
    }
    assert_eq!(compiled.len(), 2);
    for (case, claims) in &compiled {
        assert!(claims.is_superset(failures) && claims.len() > failures.len(), "{case:?}: {claims:?}");
    }
}

#[tokio::test]
#[cfg(feature = "mssql")]
async fn competing_forcing_and_same_input_ab_comparisons_keep_conditional_non_exclusive_verdicts() {
    // Forced plan in QueryHistory retains its forcing caveat and non-executable informational actionability in Gold.
    let (source, mut records) = query_cohort_evidence(QueryCohortCase::PlanVariation);
    for row in &mut records {
        if let TelemetryRecord::PlanDefinition(plan) = row
            && plan.identity.plan_id == "47"
        {
            plan.native_properties.insert("is_forced_plan".into(), "true".into());
        }
    }
    let warehouse = Warehouse::open(
        ReadOnlyFixture::capture_at(source, records, 8_850_700, "2020-01-01T12:00:00Z", "2020-01-01T12:00:05Z").await,
        false,
    )
    .await;
    let capture = warehouse.read(QUERY_FAMILIES).await;
    let synthesizer = ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "forced-variation-gold-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let diagnosis = synthesizer.synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    diagnosis.validate().unwrap();
    let finding = diagnosis.findings.iter().find(|f| f.finding.check == "parameter-sensitive").expect("plan variation");
    assert_eq!(finding.finding.actionability, Actionability::Information);
    assert_eq!(finding.finding.severity, Severity::Low);
    assert!(matches!(finding.finding.facts.runtime_variation, Some(FindingRuntimeVariation::PlanAverages { .. })));
    assert!(finding.finding.fix.as_ref().unwrap().sql.is_none());

    // Current-source same-input A/B comparison distinguishes unequal vs equal compile-time integers without exclusive blame.
    let sql = "SELECT payload FROM dbo.orders WHERE customer = @customer";
    let reused = crate::capture_fixtures::mssql_plan_capture::parse_statement(&scalar_lookup_xml(sql), None).unwrap();
    let fresh_scan_xml = r#"<ShowPlanXML Version="1.539" Build="16.0.1000.6" xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementId="1" StatementText="SELECT payload FROM dbo.orders WHERE customer = @customer" StatementType="SELECT" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="5" RetrievedFromCache="false"><QueryPlan>
<ParameterList><ColumnReference Column="@customer" ParameterDataType="int" ParameterCompiledValue="(1)" ParameterRuntimeValue="(1)"/></ParameterList>
<RelOp NodeId="10" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" Parallel="false" EstimateRows="5000" EstimatedRowsRead="5000" EstimatedTotalSubtreeCost="5">
  <OutputList><ColumnReference Database="[app]" Schema="[dbo]" Table="[orders]" Alias="[o]" Column="payload"/></OutputList>
  <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="5000" ActualRowsRead="5000" ActualExecutions="1" ActualLogicalReads="500"/></RunTimeInformation>
  <IndexScan Ordered="false"><Object Database="[app]" Schema="[dbo]" Table="[orders]" Index="[pk_orders]" Alias="[o]" IndexKind="Clustered"/></IndexScan>
</RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let fresh_scan = crate::capture_fixtures::mssql_plan_capture::parse_statement(fresh_scan_xml, None).unwrap();
    let pair = crate::capture_fixtures::mssql_plan_capture::runtime_input_pair(&reused, &fresh_scan);
    assert_eq!(pair.relation(), NativeRuntimeInputRelation::Same);
    let cmp = culprit_plans::plan_compare::compare_native_pair_in(
        pair,
        culprit_core::analysis::plan_presentation::PlanInput::from_view(crate::fixture_admission::admit_plan(&reused))
            .portable(),
        culprit_core::analysis::plan_presentation::PlanInput::from_view(crate::fixture_admission::admit_plan(
            &fresh_scan,
        ))
        .portable(),
        "Cached lookup",
        "Fresh scan",
        Default::default(),
    )
    .unwrap();
    let scenario = cmp.scenarios.iter().find(|s| s.kind == ScenarioKind::Parameters).expect("parameter A/B scenario");
    assert!(scenario.detail.as_deref().unwrap().contains(&t!("insight.parameter_reuse.limit")));
    assert!(!scenario.detail.as_deref().unwrap().contains(&t!("insight.parameter_reuse.equal_compile_input")));
}
