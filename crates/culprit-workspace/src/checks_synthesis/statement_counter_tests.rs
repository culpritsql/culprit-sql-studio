use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::ObjectRecoveryReader;
use culprit_model::derived_diagnosis::CollectedAnalysisLimit as Limit;
use culprit_model::{
    Counter, MeasurementScope,
    coverage::StateSourceCoverage,
    derived_diagnosis::{DerivedDisplayContext, DerivedOutputCoverage, DerivedOutputGap},
    identity::{DatabaseIdentity, NativeQueryIdentity},
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    time::{ResetMarker, canonical_time},
    workload::StatementOrigin,
};
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use culprit_postgres_knowledge::statements::{PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED};
#[cfg(feature = "collector")]
use culprit_protocol::CollectionStatus;
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, QueryDefinition};
use culprit_protocol::{
    EarlierTotals, ShownStatements, SourcePartition, StatementCounter, StatementCounterBlock, StatementCounterSample,
    StatementPopulation, StatementsSince, UnlistedStatements,
    derived_diagnosis::{DerivedFindingAssessment, DerivedFindingScope, participants::DerivedStatementIdentity},
};

use crate::capture_fixtures::ReadOnlyFixture;
use crate::capture_fixtures::settings_findings::SettingsFindingCase;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::delivery::recovery::reopen;
use std::sync::atomic::{AtomicU64, Ordering};

fn evidence(complete: bool, calls: u64) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, _) =
        crate::capture_fixtures::settings_findings::settings_finding_evidence(SettingsFindingCase::Enabled);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
        scope: None,
    } = &mut source.observation
    else {
        panic!("actual final acquisition fixture")
    };
    source.source = "postgres-statement-counters".into();
    *settings_context = None;
    snapshot.dataset = SnapshotDataset::StatementCounters;
    snapshot.records = 1;
    snapshot.sources = vec![StateSourceCoverage::observed("pg_stat_statements".into(), 1, complete)];
    source.partition = execution.partition.clone();
    let sample = StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: "17".into(),
            qualifiers: [
                ("dbid".into(), "16384".into()),
                ("userid".into(), "41".into()),
                ("toplevel".into(), "true".into()),
                ("stats_since".into(), "2020-01-01T10:00:00Z".into()),
                ("postmaster_started_at".into(), "2020-01-01T00:00:00Z".into()),
            ]
            .into(),
        },
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse(&snapshot.observed_until).unwrap(),
        reset: ResetMarker::At("2020-01-01T10:00:00Z".into()),
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(calls),
            },
            StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(if calls == 0 { 0.0 } else { 20.0 }),
            },
        ],
        distributions: vec![],
    };
    let records = vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
        "pg_stat_statements",
        sample.key().unwrap(),
        culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
    ))];
    (source, records)
}

async fn seal_original(source: CollectionDescription, records: Vec<TelemetryRecord>) -> EvidenceCapture {
    static NEXT: AtomicU64 = AtomicU64::new(8_200_000);
    let fixture = ReadOnlyFixture::capture_at(
        source,
        records,
        NEXT.fetch_add(1, Ordering::SeqCst),
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let transport = fixture.transport();
    let recovery = ObjectRecoveryReader::open(transport.clone(), fixture.contract).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let reader = EvidenceReader::new(fixture.store, Arc::new(ProjectionIndexes::new(transport)));
    reader
        .read_capture(&range, &[EvidenceFamily::OperationalSamples], EvidenceReadBudget::default(), None)
        .await
        .unwrap()
}

fn project(capture: &EvidenceCapture) -> DerivedDiagnosis {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "controlled-counter-assessment-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
    .synthesize_captures(
        capture,
        &[],
        "2020-01-01T12:02:00Z",
        &DerivedDisplayContext {
            connection_alias: "Approved counter alias".into(),
            environment: None,
            database_name: None,
        },
    )
    .unwrap()
}
fn assessment(output: &DerivedDiagnosis) -> &DerivedFindingAssessment {
    assert_eq!(output.description.finding_evaluations.assessment_count, 1);
    let [assessment] = output.description.finding_evaluations.assessments.as_slice() else { panic!() };
    assert_eq!(assessment.scope, DerivedFindingScope::StatementCounters);
    assessment
}

#[tokio::test]
async fn canonical_pg_counter_point_has_explicit_application_analysis_gaps_and_no_fabricated_findings() {
    let (source, records) = evidence(true, 4);
    let capture = seal_original(source, records).await;
    assert!(capture.is_read_complete());
    let original = serde_json::to_vec(capture.source()).unwrap();
    let output = project(&capture);
    output.validate().unwrap();
    assert!(output.findings.is_empty() && output.incidents.is_empty());
    let assessed = assessment(&output);
    for reason in [
        Limit::MissingQueryDefinition,
        Limit::UnknownStatementOrigin,
        Limit::RuntimeDenominatorUnavailable,
        Limit::ExecutionPopulationUnknown,
    ] {
        assert!(assessed.limitations.contains(&reason));
    }
    assert_eq!(assessed.input, 0);
    assert!(assessed.checks.is_empty());
    assert_eq!(output.description.inputs[0].capture, capture.verified_original().unwrap().original().clone());
    assert!(matches!(
        output.description.output_coverage.findings,
        DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::AnalysisSourceUnavailable }
    ));
    assert!(output.description.limitations().contains(&culprit_model::t!("view.synthesis.limit.analysis_source")));
    assert_eq!(serde_json::to_vec(capture.source()).unwrap(), original);
    let serialized = serde_json::to_string(&output).unwrap();
    for private in ["fixture.invalid", "native-pg-system", "native-pg-member"] {
        assert!(!serialized.contains(private));
    }
    let reopened: DerivedDiagnosis = serde_json::from_str(&serialized).unwrap();
    reopened.validate().unwrap();
    assert_eq!(assessment(&reopened), assessed);
}

#[tokio::test]
async fn native_partial_and_measured_zero_points_do_not_become_healthy_empty_application_workloads() {
    for (complete, calls) in [(false, 4), (true, 0)] {
        let (source, records) = evidence(complete, calls);
        let capture = seal_original(source, records).await;
        let output = project(&capture);
        assert!(output.findings.is_empty());
        assert!(output.description.input_read_complete, "selected canonical EOF is independent of native coverage");
        assert_eq!(assessment(&output).limitations.contains(&Limit::RuntimeBounds), !complete);
        assert!(matches!(
            output.description.output_coverage.findings,
            DerivedOutputCoverage::ContextUnavailable { .. }
        ));
    }
}

#[tokio::test]
async fn raw_integer_precision_and_missing_duration_stay_explicit_without_invented_sql_or_origin() {
    let (source, records) = evidence(true, 9_007_199_254_740_993);
    let capture = seal_original(source, records).await;
    let output = project(&capture);
    assert!(assessment(&output).limitations.contains(&Limit::CounterPrecision));
    let (source, mut records) = evidence(true, 4);
    let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::StatementCounters(sample) = &mut row.body else { panic!() };
    sample.totals.retain(|counter| counter.key != RuntimeMetricKey::Duration);
    let capture = seal_original(source, records).await;
    let output = project(&capture);
    assert!(assessment(&output).limitations.contains(&Limit::DurationUnavailable));
    assert!(output.findings.is_empty());
}

#[tokio::test]
async fn legacy_and_distributed_originals_preserve_native_scope_without_a_database_wide_application_claim() {
    for (source, records) in crate::capture_fixtures::statement_work::statement_work_evidence_cases() {
        let capture = seal_original(source, records).await;
        let output = project(&capture);
        output.validate().unwrap();
        assert!(output.findings.is_empty());
        assert!(assessment(&output).limitations.contains(&Limit::ExecutionPopulationUnknown));
        assert!(matches!(
            output.description.output_coverage.findings,
            DerivedOutputCoverage::ContextUnavailable { .. }
        ));
    }
}

#[cfg(feature = "collector")]
#[tokio::test]
async fn automatic_completed_counter_capture_seals_its_assessment_through_the_existing_queue_with_zero_native_work() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::CompletedCaptureBudget,
        synthesis::{AutomaticSynthesis, SynthesisTurn},
    };
    let policy = ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "automatic-counter-assessment-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let automatic = AutomaticSynthesis::new(Arc::new(policy), CompletedCaptureBudget::default()).unwrap();
    let (source, records) = evidence(true, 4);
    let mut fixture = Box::pin(LocalCaptureFixture::with_automatic_synthesis(source, records, &automatic)).await;
    assert_eq!(fixture.manifest.status, CollectionStatus::Complete);
    let original = fixture.original_reference();
    let outbox = fixture.outbox.as_mut().unwrap();
    let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let SynthesisTurn::Committed { primary, output, queue_retired, .. } =
        outbox.delivery().synthesize_pending(&automatic, guard.handle(), ()).await.unwrap()
    else {
        panic!("actual queued synthesis commits")
    };
    assert_eq!(primary, original);
    assert!(queue_retired);
    let sealed = outbox.verify(&output.capture.observation_id).await.unwrap();
    assert_eq!(sealed.status, CollectionStatus::Complete);
    assert_eq!(sealed.source_queries, 0);
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
    let SourceObservation::DerivedDiagnosis(header) = sealed.description.unwrap().observation else { panic!() };
    assert_eq!(header.inputs[0].capture, original);
    assert_eq!(header.counts.findings, 0);
    assert_eq!(header.finding_evaluations.assessments[0].scope, DerivedFindingScope::StatementCounters);
    assert!(header.finding_evaluations.assessments[0].limitations.contains(&Limit::MissingQueryDefinition));
    assert!(matches!(header.output_coverage.findings, DerivedOutputCoverage::ContextUnavailable { .. }));
}

fn identity_for(query_id: &str, user: &str, toplevel: bool, since: &str) -> NativeQueryIdentity {
    NativeQueryIdentity {
        query_id: query_id.into(),
        qualifiers: [
            ("dbid".into(), "16384".into()),
            ("userid".into(), user.into()),
            ("toplevel".into(), toplevel.to_string()),
            ("stats_since".into(), canonical_time(since).unwrap()),
            ("postmaster_started_at".into(), canonical_time("2020-01-01T00:00:00Z").unwrap()),
        ]
        .into(),
    }
}

fn counter_row(
    identity: NativeQueryIdentity,
    observed_at: &str,
    calls: u64,
    total_ms: f64,
    hits: u64,
    reads: u64,
    rows: u64,
) -> TelemetryRecord {
    let since = identity.qualifiers["stats_since"].clone();
    let sample = StatementCounterSample {
        member: None,
        identity,
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse(observed_at).unwrap(),
        reset: ResetMarker::At(since),
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(calls),
            },
            StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(total_ms),
            },
            StatementCounter {
                key: RuntimeMetricKey::Rows,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(rows),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-hits".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(hits),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-reads".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(reads),
            },
            StatementCounter {
                key: RuntimeMetricKey::TemporaryBlocksWritten,
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(512),
            },
        ],
        distributions: vec![],
    };
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        "pg_stat_statements",
        sample.key().unwrap(),
        culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
    ))
}

fn sample(row: &TelemetryRecord) -> StatementCounterSample {
    match row {
        TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::StatementCounters(sample),
            ..
        }) => (**sample).clone(),
        TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::StatementCounterBlock(block),
            ..
        }) if block.samples.len() == 1 => block.samples[0].clone(),
        _ => panic!("a statement"),
    }
}

/// The same statements in one record, as a server's read delivers them.
fn shared(rows: Vec<TelemetryRecord>) -> TelemetryRecord {
    one_record(StatementCounterBlock::pack(rows.iter().map(sample).collect()))
}

fn one_record(blocks: Vec<StatementCounterBlock>) -> TelemetryRecord {
    one_record_of("pg_stat_statements", blocks)
}

fn one_record_of(view: &str, blocks: Vec<StatementCounterBlock>) -> TelemetryRecord {
    let [block] = <[_; 1]>::try_from(blocks).unwrap();
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        view,
        block.key().unwrap(),
        culprit_core::ObservationBody::StatementCounterBlock(Box::new(block)),
    ))
}

/// A read of a server that has only these statements, with what the read before had of them.
fn compared(
    (mut source, rows): (CollectionDescription, Vec<TelemetryRecord>),
    before: &[TelemetryRecord],
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let before: Vec<_> = before.iter().map(sample).collect();
    let changes: Vec<_> = rows
        .iter()
        .map(|row| {
            let now = sample(row);
            let earlier = before.iter().find(|before| before.identity == now.identity).expect("no new statement");
            let earlier = EarlierTotals::Counted { reset: earlier.reset.clone(), totals: earlier.totals.clone() };
            (now, earlier)
        })
        .collect();
    let all = StatementPopulation {
        scope: MeasurementScope::Database,
        observed_at: changes[0].0.observed_at.clone(),
        reset: ResetMarker::Unknown,
        removals: Some(Counter::new(0)),
        statements: changes.len() as u32,
        totals: changes[0].0.totals.clone(),
        since: Some(StatementsSince {
            observed_at: before[0].observed_at.clone(),
            removals: Some(Counter::new(0)),
            totals: before[0].totals.clone(),
            unchanged: 0,
            unlisted: UnlistedStatements::none(),
            nested: UnlistedStatements::none(),
        }),
    };
    let view = view_of(&source);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = 2;
    snapshot.sources = vec![StateSourceCoverage::observed(view.clone(), 2, true)];
    let all = culprit_core::Observation::sample(
        view.as_str(),
        StatementPopulation::KEY,
        culprit_core::ObservationBody::StatementPopulation(Box::new(all)),
    );
    let listed = one_record_of(&view, StatementCounterBlock::pack_changes(changes));
    (source, vec![listed, TelemetryRecord::Operational(all)])
}

/// Where the server keeps the counters of its statements.
fn view_of(counters: &CollectionDescription) -> String {
    let [view] = counters.observation.snapshot().unwrap().sources.as_slice() else { panic!("one view") };
    view.source.clone()
}

fn definition_capture_from(
    counter_source: &CollectionDescription,
    from: &str,
    until: &str,
    entries: Vec<(NativeQueryIdentity, StatementOrigin, DefinitionPayload)>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let view = view_of(counter_source);
    let mut source = counter_source.clone();
    source.source = source.source.replace("statement-counters", "statement-definitions");
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.dataset = SnapshotDataset::StatementDefinitions;
    snapshot.observed_from = from.into();
    snapshot.observed_until = until.into();
    snapshot.records = entries.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::observed(view.clone(), entries.len() as u32, true)];
    execution.observed_from = from.into();
    execution.observed_until = until.into();
    let records = entries
        .into_iter()
        .map(|(identity, origin, sql)| {
            let def = definition(&source, identity, origin, sql);
            TelemetryRecord::ObjectDefinition(
                ObjectDefinitionRecord::new(view.clone(), ObjectDefinitionFact::Statement(Box::new(def))).unwrap(),
            )
        })
        .collect();
    (source, records)
}

fn definition(
    source: &CollectionDescription,
    identity: NativeQueryIdentity,
    origin: StatementOrigin,
    sql: DefinitionPayload,
) -> QueryDefinition {
    QueryDefinition {
        id: identity.definition_id(source).unwrap(),
        origin,
        monitoring_template_id: None,
        identity,
        variant_family: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: Some("64".into()),
        sql,
    }
}

/// The same read with the SQL that sessions have shown of its statements.
fn with_shown(
    (mut source, mut rows): (CollectionDescription, Vec<TelemetryRecord>),
    definitions: Vec<QueryDefinition>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    rows.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
        "pg_stat_statements",
        ShownStatements::KEY,
        culprit_core::ObservationBody::ShownStatements(Box::new(ShownStatements {
            scope: MeasurementScope::Database,
            definitions,
        })),
    )));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::observed("pg_stat_statements".into(), rows.len() as u32, true)];
    (source, rows)
}

async fn seal_stream(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    family: EvidenceFamily,
    collected_from: &str,
    collected_until: &str,
) -> EvidenceCapture {
    static NEXT_STREAM: AtomicU64 = AtomicU64::new(8_300_000);
    let fixture = ReadOnlyFixture::capture_at(
        source,
        records,
        NEXT_STREAM.fetch_add(1, Ordering::SeqCst),
        collected_from,
        collected_until,
    )
    .await;
    let transport = fixture.transport();
    let recovery = ObjectRecoveryReader::open(transport.clone(), fixture.contract).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let reader = EvidenceReader::new(fixture.store, Arc::new(ProjectionIndexes::new(transport)));
    reader.read_capture(&range, &[family], EvidenceReadBudget::default(), None).await.unwrap()
}

fn project_with_context(primary: &EvidenceCapture, context: &[&EvidenceCapture]) -> DerivedDiagnosis {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "controlled-counter-definitions-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
    .synthesize_captures(
        primary,
        context,
        "2020-01-01T12:05:00Z",
        &DerivedDisplayContext {
            connection_alias: "Approved counter alias".into(),
            environment: None,
            database_name: None,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn same_owner_pg_definitions_and_counters_emit_performance_findings_without_cross_entry_or_culprit_pollution() {
    let (mut counter_source, _) = evidence(true, 1);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut counter_source.observation
    else {
        panic!()
    };
    snapshot.observed_from = "2020-01-01T12:00:00Z".into();
    snapshot.observed_until = "2020-01-01T12:00:01Z".into();
    execution.observed_from = snapshot.observed_from.clone();
    execution.observed_until = snapshot.observed_until.clone();

    let heavy_id = identity_for("101", "41", true, "2020-01-01T08:00:00Z");
    let culprit_id = identity_for("102", "41", true, "2020-01-01T08:00:00Z");
    let nested_id = identity_for("101", "41", false, "2020-01-01T08:00:00Z");
    let counter_records = vec![
        counter_row(heavy_id.clone(), "2020-01-01T12:00:00.500Z", 50, 90_000.0, 200_000, 50_000, 50),
        counter_row(culprit_id.clone(), "2020-01-01T12:00:00.500Z", 500, 500_000.0, 100, 0, 500),
        counter_row(nested_id.clone(), "2020-01-01T12:00:00.500Z", 50, 80_000.0, 100_000, 10_000, 50),
    ];
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::Acquisition { .. }), scope: None } =
        &mut counter_source.observation
    else {
        panic!()
    };
    snapshot.records = counter_records.len() as u32;
    snapshot.sources =
        vec![StateSourceCoverage::observed("pg_stat_statements".into(), counter_records.len() as u32, true)];

    let (defs_source, defs_records) = definition_capture_from(
        &counter_source,
        "2020-01-01T11:30:00Z",
        "2020-01-01T11:30:01Z",
        vec![
            (
                heavy_id.clone(),
                StatementOrigin::Application,
                DefinitionPayload::sql_with_grammar(
                    "SELECT payload FROM public.orders WHERE tenant_secret = 'private-9264' AND status = 'open'",
                    crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
                ),
            ),
            (
                culprit_id,
                StatementOrigin::Culprit,
                DefinitionPayload::sql_with_grammar(
                    "/* culprit */ SELECT count(*) FROM pg_stat_activity",
                    crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
                ),
            ),
            (
                nested_id,
                StatementOrigin::Application,
                DefinitionPayload::sql_with_grammar(
                    "SELECT inner_step FROM public.audit_log",
                    crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
                ),
            ),
        ],
    );

    let counters = seal_stream(
        counter_source.clone(),
        counter_records.clone(),
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:02Z",
    )
    .await;
    let defs = seal_stream(
        defs_source.clone(),
        defs_records,
        EvidenceFamily::ObjectDefinitions,
        "2020-01-01T11:30:00Z",
        "2020-01-01T11:30:02Z",
    )
    .await;
    let output = project_with_context(&counters, &[&defs]);
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert!(!output.findings.is_empty(), "heavy application query produces ordinary performance findings");
    let serialized = serde_json::to_string(&output).unwrap();
    assert!(!serialized.contains("private-9264"));
    assert!(!serialized.contains("pg_stat_activity"), "culprit-tagged queries never enter application findings");
    assert!(!serialized.contains("audit_log"), "nested statements do not duplicate top-level database work");
    let heavy = output.findings.iter().find(|finding| finding.finding.check == "heavy-query").expect("heavy-query");
    let [named] = &heavy.case.participants.entries[..] else { panic!("{:?}", heavy.case.participants) };
    let [known] = &named.statements[..] else { panic!("{named:?}") };
    assert_eq!(known.statement().identity, Some(DerivedStatementIdentity::StatementCounters(heavy_id.clone())));
    assert!(known.statement().history.is_none(), "it was measured with counters, and nothing searched a query history");
    assert!(matches!(known.statement().sql, DefinitionPayload::Available { .. }));
    let definitions = defs.verified_original().unwrap().original().clone();
    assert!(named.evidence.iter().any(|row| row.capture_ref() == definitions), "the row that has its text");
    assert_eq!(heavy.inputs.len(), 2, "both counter point and statement definition row are referenced");
    assert!(heavy.finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none()), "no executable DDL without schema");

    let mut one_record = counter_source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut one_record.observation else { panic!() };
    snapshot.records = 1;
    snapshot.sources = vec![StateSourceCoverage::observed("pg_stat_statements".into(), 1, true)];
    let together = seal_stream(
        one_record,
        vec![shared(counter_records.clone())],
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:02Z",
    )
    .await;
    let from_one = project_with_context(&together, &[&defs]);
    from_one.validate().unwrap();
    let findings = |output: &DerivedDiagnosis| -> Vec<_> {
        output.findings.iter().map(|one| serde_json::to_value(&one.finding).unwrap()).collect()
    };
    assert_eq!(findings(&from_one), findings(&output), "a shared record changes no finding");
    let original = together.verified_original().unwrap().reference(0).unwrap();
    assert!(from_one.findings.iter().all(|one| one.inputs.contains(&original)));

    // Same queryid under a different userid or stats_since never borrows another entry's definition.
    let mut wrong_user_id = heavy_id.clone();
    wrong_user_id.qualifiers.insert("userid".into(), "99".into());
    let (wrong_defs_source, wrong_defs_records) = definition_capture_from(
        &counter_source,
        "2020-01-01T11:30:00Z",
        "2020-01-01T11:30:01Z",
        vec![(
            wrong_user_id,
            StatementOrigin::Application,
            DefinitionPayload::sql_with_grammar(
                "SELECT payload FROM public.orders",
                crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
            ),
        )],
    );
    let wrong_defs = seal_stream(
        wrong_defs_source,
        wrong_defs_records,
        EvidenceFamily::ObjectDefinitions,
        "2020-01-01T11:30:00Z",
        "2020-01-01T11:30:02Z",
    )
    .await;
    let unjoined = project_with_context(&counters, &[&wrong_defs]);
    unjoined.validate().unwrap();
    assert!(unjoined.findings.is_empty());
    assert!(assessment(&unjoined).limitations.contains(&Limit::MissingQueryDefinition));

    // Foreign process epoch or standby-vs-primary role mismatch falls back to counter-only limitations.
    let mut foreign_defs_source = defs_source;
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut foreign_defs_source.observation
    else {
        panic!()
    };
    snapshot.records = 0;
    snapshot.sources = vec![StateSourceCoverage::observed("pg_stat_statements".into(), 0, true)];
    execution.database_writable = Some(false);
    let foreign_defs = seal_stream(
        foreign_defs_source,
        vec![],
        EvidenceFamily::ObjectDefinitions,
        "2020-01-01T11:30:00Z",
        "2020-01-01T11:30:02Z",
    )
    .await;
    let mismatched = project_with_context(&counters, &[&foreign_defs]);
    assert!(matches!(
        mismatched.description.output_coverage.findings,
        DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::AnalysisSourceUnavailable }
    ));
}

#[tokio::test]
async fn one_read_bounds_its_interval_and_keeps_the_cost_of_a_statement_that_nobody_may_see() {
    let app_id = identity_for("201", "41", true, "2020-01-01T08:00:00Z");
    let restricted_id = identity_for("202", "42", true, "2020-01-01T08:00:00Z");
    let mut earlier_records = vec![
        counter_row(app_id.clone(), "2020-01-01T10:00:00.500Z", 10, 1_000.0, 100, 10, 10),
        counter_row(restricted_id.clone(), "2020-01-01T10:00:00.500Z", 10, 1_000.0, 100, 10, 10),
    ];

    // Over 10:00..12:00 (2h), restricted_id takes 99,000ms while app_id takes only 1,000ms (1% share < 5%).
    // Retaining restricted_id's cost in the denominator prevents app_id from falsely claiming 100% share!
    let (mut later_source, _) = evidence(true, 1);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut later_source.observation
    else {
        panic!()
    };
    snapshot.observed_from = "2020-01-01T12:00:00Z".into();
    snapshot.observed_until = "2020-01-01T12:00:01Z".into();
    execution.observed_from = snapshot.observed_from.clone();
    execution.observed_until = snapshot.observed_until.clone();
    let mut later_records = vec![
        counter_row(app_id.clone(), "2020-01-01T12:00:00.500Z", 20, 2_000.0, 200, 20, 20),
        counter_row(restricted_id.clone(), "2020-01-01T12:00:00.500Z", 110, 100_000.0, 200, 20, 110),
    ];

    let (defs_source, defs_records) = definition_capture_from(
        &later_source,
        "2020-01-01T11:55:00Z",
        "2020-01-01T11:55:01Z",
        vec![
            (
                app_id,
                StatementOrigin::Application,
                DefinitionPayload::sql_with_grammar(
                    "SELECT id FROM public.accounts WHERE id = $1",
                    crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
                ),
            ),
            (
                restricted_id,
                StatementOrigin::Unknown,
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
            ),
        ],
    );

    // The app requested 8 additional workers and launched 3 in this exact two-scan interval.
    // The earlier lifetime already had a shortfall. Only its growth belongs to the new finding.
    for (record, requested, launched) in [(&mut earlier_records[0], 20, 12), (&mut later_records[0], 28, 15)] {
        let TelemetryRecord::Operational(row) = record else { unreachable!() };
        let culprit_core::ObservationBody::StatementCounters(sample) = &mut row.body else { unreachable!() };
        for (key, value) in [(PG_WORKERS_REQUESTED, requested), (PG_WORKERS_LAUNCHED, launched)] {
            sample.totals.push(StatementCounter {
                key: RuntimeMetricKey::Native(key.into()),
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(value),
            });
        }
    }
    let (later_source, later_records) = compared((later_source, later_records), &earlier_records);
    let later = seal_stream(
        later_source,
        later_records,
        EvidenceFamily::OperationalSamples,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:02Z",
    )
    .await;
    let defs = seal_stream(
        defs_source,
        defs_records,
        EvidenceFamily::ObjectDefinitions,
        "2020-01-01T11:55:00Z",
        "2020-01-01T11:55:02Z",
    )
    .await;

    let output = project_with_context(&later, &[&defs]);
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    let workers = output
        .findings
        .iter()
        .find(|row| row.finding.check == "parallel-worker-shortfall")
        .expect("guarded interval shortfall");
    assert_eq!(workers.inputs.len(), 2, "its counters and its text");
    assert!(
        workers.finding.summary.contains("requested 8") && workers.finding.summary.contains("launched 3"),
        "{}",
        workers.finding.summary
    );
    assert!(
        !output.findings.iter().any(|finding| finding.finding.check == "heavy-query"),
        "restricted statement cost remains in the denominator so a 1% query is not flagged as 100% heavy"
    );
    let assessed = assessment(&output);
    assert!(assessed.limitations.contains(&Limit::UnknownStatementOrigin));
    assert!(assessed.limitations.contains(&Limit::QueryTextUnavailable));
}

#[cfg(feature = "collector")]
#[tokio::test]
async fn automatic_synthesis_selects_retained_same_owner_definitions_and_publishes_pg_performance_findings() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::CompletedCaptureBudget,
        synthesis::{AutomaticSynthesis, SynthesisTurn},
    };

    let policy = ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "automatic-pg-counter-findings-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let automatic = AutomaticSynthesis::new(Arc::new(policy), CompletedCaptureBudget::default()).unwrap();

    let (mut counter_source, _) = evidence(true, 1);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut counter_source.observation
    else {
        panic!()
    };
    snapshot.observed_from = "2020-01-01T12:00:00Z".into();
    snapshot.observed_until = "2020-01-01T12:00:01Z".into();
    execution.observed_from = snapshot.observed_from.clone();
    execution.observed_until = snapshot.observed_until.clone();

    let heavy_id = identity_for("301", "41", true, "2020-01-01T09:00:00Z");
    let counter_records =
        vec![counter_row(heavy_id.clone(), "2020-01-01T12:00:00.500Z", 40, 80_000.0, 90_000, 30_000, 40)];
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::Acquisition { .. }), scope: None } =
        &mut counter_source.observation
    else {
        panic!()
    };
    snapshot.records = counter_records.len() as u32;
    snapshot.sources =
        vec![StateSourceCoverage::observed("pg_stat_statements".into(), counter_records.len() as u32, true)];

    let (defs_source, defs_records) = definition_capture_from(
        &counter_source,
        "2020-01-01T11:15:00Z",
        "2020-01-01T11:15:01Z",
        vec![(
            heavy_id,
            StatementOrigin::Application,
            DefinitionPayload::sql_with_grammar(
                "SELECT line_total FROM public.invoice_lines WHERE invoice_id = $1",
                crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
            ),
        )],
    );

    let mut fixture =
        Box::pin(LocalCaptureFixture::with_automatic_synthesis(defs_source, defs_records, &automatic)).await;
    let defs_ref = fixture.original_reference();
    let mut earlier_refs = Vec::new();
    let mut before: Option<Vec<TelemetryRecord>> = None;
    for (clock, calls, elapsed) in [("11:30", 2, 50.0), ("11:45", 24, 750.0)] {
        let (mut source, _) = measured_counter_point(clock, calls, elapsed, None, None);
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { .. }),
            scope: None,
        } = &mut source.observation
        else {
            panic!()
        };
        let point = counter_row(
            identity_for("301", "41", true, "2020-01-01T09:00:00Z"),
            &snapshot.observed_until,
            calls,
            elapsed,
            20,
            10,
            10,
        );
        let (source, records) = match &before {
            Some(before) => compared((source, vec![point.clone()]), before),
            None => (source, vec![point.clone()]),
        };
        before = Some(vec![point]);
        earlier_refs.push(Box::pin(fixture.append_original(source, records)).await);
    }
    let (counter_source, counter_records) = compared((counter_source, counter_records), &before.unwrap());
    let counters_ref = Box::pin(fixture.append_original(counter_source, counter_records)).await;

    let outbox = fixture.outbox.as_mut().unwrap();
    let mut counter_output = None;
    loop {
        let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
        let turn = outbox.delivery().synthesize_pending(&automatic, guard.handle(), ()).await.unwrap();
        let SynthesisTurn::Committed { primary, output, queue_retired, .. } = turn else { break };
        assert!(queue_retired);
        let sealed = outbox.verify(&output.capture.observation_id).await.unwrap();
        assert_eq!(sealed.status, CollectionStatus::Complete);
        assert_eq!(sealed.source_queries, 0);
        if primary == counters_ref {
            counter_output = Some(sealed);
        }
    }
    let final_manifest = counter_output.expect("counter capture synthesized");
    let SourceObservation::DerivedDiagnosis(header) = final_manifest.description.unwrap().observation else { panic!() };
    assert_eq!(header.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert!(header.counts.findings >= 1, "automatic synthesis joined retained definitions to emit findings");
    assert!(header.inputs.iter().any(|input| input.capture == counters_ref));
    assert!(header.inputs.iter().any(|input| input.capture == defs_ref));
    let used: Vec<_> =
        earlier_refs.iter().map(|earlier| header.inputs.iter().any(|input| &input.capture == earlier)).collect();
    assert_eq!(used, [false, true], "the read right before is enough for two intervals that meet");
}

/// Without a capture of the server's own texts, a read of the counters stood alone and its report named nobody.
#[tokio::test]
async fn the_sql_that_a_session_showed_names_the_heavy_statement_of_the_read_that_carries_it() {
    let grammar = crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar();
    let sql = |text: &str| DefinitionPayload::sql_with_grammar(text, grammar);
    let id = |query, user| identity_for(query, user, true, "2020-01-01T08:00:00Z");
    let point = || {
        let (source, _) = measured_counter_point("12:00", 1, 1., None, None);
        let row = |id, elapsed| counter_row(id, "2020-01-01T12:00:00.500Z", 50, elapsed, 200_000, 50_000, 50);
        (source, vec![shared(vec![row(id("101", "41"), 90_000.), row(id("102", "41"), 10_000.)])])
    };
    let seal = |(source, rows)| {
        seal_stream(source, rows, EvidenceFamily::OperationalSamples, "2020-01-01T12:00:00Z", "2020-01-01T12:00:02Z")
    };
    let source = point().0;
    let shown = |sql| definition(&source, id("101", "41"), StatementOrigin::Application, sql);
    let text = |output: &DerivedDiagnosis| {
        let heavy = output.findings.iter().find(|finding| finding.finding.check == "heavy-query").expect("heavy-query");
        heavy.case.participants.entries[0].statements[0].statement().sql.shown_text().unwrap().into_owned()
    };

    let carried = seal(with_shown(point(), vec![shown(sql("SELECT payload FROM public.orders"))])).await;
    let output = project_with_context(&carried, &[]);
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(text(&output), "SELECT payload FROM public.orders");
    let heavy = output.findings.iter().find(|finding| finding.finding.check == "heavy-query").unwrap();
    let original = carried.verified_original().unwrap();
    assert_eq!(heavy.inputs, [original.reference(0).unwrap(), original.reference(1).unwrap()], "both of one read");
    let limits = &assessment(&output).limitations;
    assert!(limits.contains(&Limit::MissingQueryDefinition), "nobody has shown the other one");
    assert!(!limits.contains(&Limit::QueryTextCut) && !limits.contains(&Limit::QueryTextOfAnotherUser));

    let mut cut = shown(sql("SELECT payload FROM public.orders WHERE sta").with_cut(true));
    cut.context.insert("text-of-userid".into(), "42".into());
    let output = project_with_context(&seal(with_shown(point(), vec![cut])).await, &[]);
    assert_eq!(text(&output), "SELECT payload FROM public.orders WHERE sta…");
    let limits = &assessment(&output).limitations;
    assert!(limits.contains(&Limit::QueryTextCut) && limits.contains(&Limit::QueryTextOfAnotherUser));

    let recorded = |sql| {
        let entries = vec![(id("101", "41"), StatementOrigin::Application, sql)];
        let at = ["2020-01-01T11:30:00Z", "2020-01-01T11:30:01Z"];
        let (source, rows) = definition_capture_from(&source, at[0], at[1], entries);
        seal_stream(source, rows, EvidenceFamily::ObjectDefinitions, at[0], at[1])
    };
    let own = recorded(sql("SELECT payload, id FROM public.orders")).await;
    assert_eq!(text(&project_with_context(&carried, &[&own])), "SELECT payload, id FROM public.orders");
    let refused = recorded(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }).await;
    assert_eq!(text(&project_with_context(&carried, &[&refused])), "SELECT payload FROM public.orders");
}

fn measured_counter_point(
    hour_minute: &str,
    calls: u64,
    elapsed: f64,
    workers: Option<(u64, u64)>,
    blocks: Option<u64>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let from = format!("2020-01-01T{hour_minute}:00Z");
    let until = format!("2020-01-01T{hour_minute}:01Z");
    let identity = identity_for("410", "41", true, "2020-01-01T08:00:00Z");
    let (mut source, _) = evidence(true, 1);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.observed_from = from.clone();
    snapshot.observed_until = until.clone();
    execution.observed_from = from;
    execution.observed_until = until.clone();
    let mut row = counter_row(identity, &until, calls, elapsed, 100, 20, 10);
    let TelemetryRecord::Operational(observed) = &mut row else { panic!() };
    let culprit_core::ObservationBody::StatementCounters(sample) = &mut observed.body else { panic!() };
    sample.totals.retain(|counter| counter.key != RuntimeMetricKey::TemporaryBlocksWritten);
    if let Some(blocks) = blocks {
        sample.totals.push(StatementCounter {
            key: RuntimeMetricKey::TemporaryBlocksWritten,
            unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
            total: MeasurementValue::count(blocks),
        });
    }
    if let Some((requested, launched)) = workers {
        for (name, value) in [(PG_WORKERS_REQUESTED, requested), (PG_WORKERS_LAUNCHED, launched)] {
            sample.totals.push(StatementCounter {
                key: RuntimeMetricKey::Native(name.into()),
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(value),
            });
        }
    }
    (source, vec![shared(vec![row])])
}

/// What one database of this server counted in the quarter of an hour before 11:45, in which its statement read so many
/// pages from the storage, and the text of the statement.
pub(super) fn who_read(
    server: &culprit_model::identity::SharedResourceIdentity,
    (database, oid): (&str, &str),
    pages: u64,
) -> [(CollectionDescription, Vec<TelemetryRecord>); 2] {
    let mut identity = identity_for("301", "41", true, "2020-01-01T08:00:00Z");
    identity.qualifiers.insert("dbid".into(), oid.into());
    let counted = |clock, calls, elapsed, pages| {
        let (mut source, _) = measured_counter_point(clock, calls, elapsed, None, None);
        source.target = DatabaseIdentity::server(engine_ids::POSTGRES, database, "fixture.invalid", 5432, None).into();
        // Each database has an epoch of its own.
        source.partition = SourcePartition::InstanceLocal {
            member: Some(server.clone()),
            epoch: Some(format!("{database} since the start")),
        };
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
            scope: None,
        } = &mut source.observation
        else {
            panic!("an acquisition")
        };
        execution.target = source.target.clone();
        execution.partition = source.partition.clone();
        let row = counter_row(identity.clone(), &snapshot.observed_until, calls, elapsed, 100, pages, 10);
        (source, vec![row])
    };
    let (_, before) = counted("11:30", 2, 50.0, 10);
    let counters = compared(counted("11:45", 42, 80_000.0, 10 + pages), &before);
    let sql = DefinitionPayload::sql_with_grammar(
        &format!("SELECT amount FROM public.{database}_lines WHERE id = $1"),
        crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
    );
    let texts = vec![(identity, StatementOrigin::Application, sql)];
    let definitions = definition_capture_from(&counters.0, "2020-01-01T11:15:00Z", "2020-01-01T11:15:01Z", texts);
    [counters, definitions]
}

async fn definitions_for_two_users(primary: &EvidenceCapture) -> EvidenceCapture {
    let entry = |user, sql: &str| {
        (
            identity_for("410", user, true, "2020-01-01T08:00:00Z"),
            StatementOrigin::Application,
            DefinitionPayload::sql_with_grammar(
                sql,
                crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
            ),
        )
    };
    let (source, rows) = definition_capture_from(
        primary.source(),
        "2020-01-01T10:50:00Z",
        "2020-01-01T10:50:01Z",
        vec![entry("41", "SELECT id FROM public.accounts"), entry("42", "SELECT id FROM public.customers")],
    );
    seal_stream(source, rows, EvidenceFamily::ObjectDefinitions, "2020-01-01T10:50:00Z", "2020-01-01T10:50:01Z").await
}

#[tokio::test]
async fn only_the_declared_statement_stream_can_supply_postgres_work_and_definitions() {
    // All four captures share the actual database, process, query id, user, reset and time.
    // The native view is the sole difference between the two pairs of otherwise valid rows.
    let mut unexpected = Vec::new();
    for (counter_view, definition_view) in [
        ("pg_stat_statements", "pg_stat_statements"),
        ("other-native-view", "pg_stat_statements"),
        ("pg_stat_statements", "other-native-view"),
        ("other-native-view", "other-native-view"),
    ] {
        let (mut source, mut rows) = measured_counter_point("11:15", 35, 320., None, None);
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.sources[0].source = counter_view.into();
        let TelemetryRecord::Operational(point) = &mut rows[0] else { panic!() };
        point.source = counter_view.into();
        let primary = seal_stream(
            source,
            rows,
            EvidenceFamily::OperationalSamples,
            "2020-01-01T11:15:00Z",
            "2020-01-01T11:15:01Z",
        )
        .await;

        let (mut source, mut definitions) = definition_capture_from(
            primary.source(),
            "2020-01-01T10:50:00Z",
            "2020-01-01T10:50:01Z",
            vec![(
                identity_for("410", "41", true, "2020-01-01T08:00:00Z"),
                StatementOrigin::Application,
                DefinitionPayload::sql_with_grammar(
                    "SELECT id FROM public.accounts",
                    crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
                ),
            )],
        );
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.sources[0].source = definition_view.into();
        let TelemetryRecord::ObjectDefinition(definition) = &mut definitions[0] else { panic!() };
        definition.source = definition_view.into();
        let definitions = seal_stream(
            source,
            definitions,
            EvidenceFamily::ObjectDefinitions,
            "2020-01-01T10:50:00Z",
            "2020-01-01T10:50:01Z",
        )
        .await;
        let result = project_with_context(&primary, &[&definitions]);
        result.validate().unwrap();
        if counter_view == "pg_stat_statements" && definition_view == counter_view {
            assert_eq!(result.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
            assert!(!assessment(&result).checks.is_empty());
        } else if !assessment(&result).checks.is_empty()
            || !result.findings.is_empty()
            || !matches!(result.description.output_coverage.findings, DerivedOutputCoverage::ContextUnavailable { .. })
        {
            unexpected.push((counter_view, definition_view));
        }
    }
    assert!(unexpected.is_empty(), "unqualified native views opened application analysis: {unexpected:?}");
}

#[tokio::test]
async fn statement_rosters_preserve_native_order_and_exact_user_receipts_on_reversed_delivery() {
    use culprit_core::evidence::NativeRange;
    use culprit_evidence::original_projection::statements::CounterRoster;
    use culprit_model::finding::QueryRef;
    use culprit_protocol::StatementContribution;

    let (mut source, mut rows) = measured_counter_point("11:15", 35, 320., None, None);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    let second = identity_for("410", "42", true, "2020-01-01T08:00:00Z");
    rows.push(counter_row(second, &snapshot.observed_until, 15, 610., 30, 20, 10));
    snapshot.records = 2;
    snapshot.sources = vec![StateSourceCoverage::observed("pg_stat_statements".into(), 2, true)];
    let primary =
        seal_stream(source, rows, EvidenceFamily::OperationalSamples, "2020-01-01T11:15:00Z", "2020-01-01T11:15:01Z")
            .await;
    let definitions = definitions_for_two_users(&primary).await;
    let mut primary = primary.verified_original().unwrap();
    let definitions = definitions.verified_original().unwrap();
    let expected = [primary.reference(0).unwrap(), primary.reference(1).unwrap()];

    for _ in 0..2 {
        let counters = CounterRoster::open::<NativeRange>(&primary).unwrap();
        let originals = [&primary, &definitions];
        let selected = counters.definitions::<NativeRange>(&originals).unwrap().unwrap();
        let rows = counters.capture().unwrap().rows;
        assert_eq!(rows.len(), 2);
        for (index, user) in ["41", "42"].into_iter().enumerate() {
            let row = &rows[index];
            assert_eq!(row.sample.identity.qualifiers["userid"], user);
            let id = counters.entry_id(&row.sample.identity).unwrap();
            let contribution =
                StatementContribution { id: id.clone(), definition: index, counter: row.position, preceding: None };
            let evidence = selected.bind(vec![contribution]).unwrap();
            let finding = evidence.finding(&[QueryRef { id, plan_node: None, note: None }], None).unwrap();
            let links = vec![expected[index].clone(), definitions.reference(index).unwrap()];
            assert_eq!(finding.links.finish(), (links, None));
        }
        primary.rows.reverse();
    }
}

#[tokio::test]
async fn a_counter_projection_can_only_issue_receipts_for_the_selected_native_entry_and_windows() {
    use culprit_core::evidence::NativeRange;
    use culprit_evidence::original_projection::statements::CounterRoster;
    use culprit_protocol::StatementContribution;

    let (source, rows) = measured_counter_point("11:15", 35, 320., None, None);
    let primary =
        seal_stream(source, rows, EvidenceFamily::OperationalSamples, "2020-01-01T11:15:00Z", "2020-01-01T11:15:01Z")
            .await;
    let definitions = definitions_for_two_users(&primary).await;
    let primary = primary.verified_original().unwrap();
    let definitions = definitions.verified_original().unwrap();
    let counters = CounterRoster::open::<NativeRange>(&primary).unwrap();
    let originals = [&primary, &definitions];
    let selected = counters.definitions::<NativeRange>(&originals).unwrap().unwrap();
    assert!(selected.preceding().is_none());
    let measured = || StatementContribution {
        id: counters.entry_id(&counters.read().points()[0].sample().identity).unwrap(),
        definition: 0,
        counter: 0,
        preceding: None,
    };
    assert!(selected.bind(vec![measured()]).is_ok());
    for substituted in [
        StatementContribution { definition: 1, ..measured() },
        StatementContribution { counter: 1, ..measured() },
        StatementContribution { id: "another owner".into(), ..measured() },
        StatementContribution { preceding: Some(0), ..measured() },
    ] {
        assert!(selected.bind(vec![substituted]).is_err());
    }
}

#[tokio::test]
async fn two_intervals_that_meet_compare_latency_and_work_per_call_and_each_stands_alone() {
    let mut captures = vec![];
    let mut before: Option<Vec<TelemetryRecord>> = None;
    for (at, calls, elapsed, workers, blocks) in
        [("11:00", 5, 20., (5, 5), 10), ("11:15", 35, 320., (35, 35), 40), ("11:30", 55, 1920., (75, 35), 240)]
    {
        let (source, rows) = measured_counter_point(at, calls, elapsed, Some(workers), Some(blocks));
        let (source, rows) = match before.replace(rows.clone()) {
            Some(before) => compared((source, rows), &before),
            None => (source, rows),
        };
        let at = format!("2020-01-01T{at}:00Z");
        let until = source.observation.snapshot().unwrap().observed_until.clone();
        captures.push(seal_stream(source, rows, EvidenceFamily::OperationalSamples, &at, &until).await);
    }
    let [start, middle, end] = captures.as_slice() else { panic!() };
    let checks = ["temp-spill", "parallel-worker-shortfall"];
    let id = identity_for("410", "41", true, "2020-01-01T08:00:00Z");
    let (source, rows) = definition_capture_from(
        end.source(),
        "2020-01-01T10:50:00Z",
        "2020-01-01T10:50:01Z",
        vec![(
            id,
            StatementOrigin::Application,
            DefinitionPayload::sql_with_grammar(
                "SELECT id FROM public.accounts",
                crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
            ),
        )],
    );
    let defs =
        seal_stream(source, rows, EvidenceFamily::ObjectDefinitions, "2020-01-01T10:50:00Z", "2020-01-01T10:50:01Z")
            .await;
    let receipts = [end, &defs, middle].map(|capture| capture.verified_original().unwrap().reference(0).unwrap());
    let result = project_with_context(end, &[&defs, middle, start]);
    for check in checks {
        let finding = result.findings.iter().find(|row| row.finding.check == check).unwrap();
        assert_eq!(finding.inputs, receipts);
        assert!(
            finding.finding.summary.contains("30 calls averaged 10 ms")
                && finding.finding.summary.contains("20 calls averaged 80 ms"),
            "{}",
            finding.finding.summary
        );
    }
    // Without the capture in the middle, the last one still says what ran in its own interval.
    let alone = project_with_context(end, &[&defs, start]);
    for check in checks {
        let finding = alone.findings.iter().find(|row| row.finding.check == check).unwrap();
        assert_eq!(finding.inputs, receipts[..2]);
        assert!(!finding.finding.summary.contains("30 calls"), "{}", finding.finding.summary);
    }
}

/// Work that the server threw out can't be listed, so the published coverage of the ranking says how often that happened.
#[tokio::test]
async fn a_ranking_says_that_the_server_removed_statements_in_between() {
    let judged = async |removals: u64| {
        let (_, before) = measured_counter_point("11:00", 5, 20.0, None, None);
        let (source, mut rows) = compared(measured_counter_point("11:15", 35, 320.0, None, None), &before);
        let Some(TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::StatementPopulation(all),
            ..
        })) = rows.last_mut()
        else {
            panic!("what the server says about all statements")
        };
        all.removals = Some(Counter::new(removals));
        let (from, until) = ("2020-01-01T11:15:00Z", "2020-01-01T11:15:01Z");
        let counters = seal_stream(source, rows, EvidenceFamily::OperationalSamples, from, until).await;
        let sql = DefinitionPayload::sql_with_grammar(
            "SELECT id FROM public.accounts",
            crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar(),
        );
        let id = identity_for("410", "41", true, "2020-01-01T08:00:00Z");
        let (from, until) = ("2020-01-01T10:50:00Z", "2020-01-01T10:50:01Z");
        let texts = vec![(id, StatementOrigin::Application, sql)];
        let (source, rows) = definition_capture_from(counters.source(), from, until, texts);
        let texts = seal_stream(source, rows, EvidenceFamily::ObjectDefinitions, from, until).await;
        let output = project_with_context(&counters, &[&texts]);
        output.validate().unwrap();
        let lost = assessment(&output).limitations.contains(&Limit::CountersLost);
        let checks = &output.description.finding_evaluations.checks;
        let ranking = checks.iter().find(|state| state.check == "heavy-query").unwrap();
        (lost, ranking.reason.clone())
    };
    let removed = Some(culprit_model::t!("evidence.statements_removed", n = 3, count = "3"));
    assert_eq!(judged(3).await, (true, removed.clone()));
    let (lost, reason) = judged(0).await;
    assert!(!lost);
    assert_ne!(reason, removed);
}

mod busy_hour;
mod named_work;
