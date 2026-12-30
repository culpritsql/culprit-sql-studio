//! Real canonical warehouse originals enter the same pure analyzer with the Collector feature disabled.

use culprit_core::{evidence::EvidenceCapture, retained_synthesis::checks_synthesis::EarlierAnalyses};
use culprit_evidence::delivery::object_store::is_payload_key;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::{
    MeasurementScope, UtcInstant,
    cause::CauseSubject,
    coverage::StateSourceCoverage,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedClaimKind, DerivedContextIssue, DerivedDisplayContext, DerivedOutputCoverage,
        DerivedParticipantRole as Role,
    },
    error::{ErrorDetail, Result},
    error_detail::DeliveryProblem,
    events::EventSource,
    ledger::{EarlierPages, HourPage, LedgerMeasure, UtcHour},
    plan::DefinitionPayload,
    time::{SourceContinuity, canonical_time},
    workload::share::{EarlierHours, HourCompared, WorkMeasure},
};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_protocol::{
    AnalyzedHour, CollectionTarget, MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES, SourcePartition, TelemetryStream,
    derived_diagnosis::{DERIVED_DIAGNOSIS_SOURCE, DerivedChangeEvaluation, participants::DerivedHistoryMatch},
};
mod agent_steps;
mod digest_regression;
mod many_rows;
mod ownership;
mod page_latches;
pub(super) use page_latches::seal_diagnostics;
mod parameter_sensitivity;
mod plan_regression;
mod references;
mod relational_inputs;
mod replication_growth;
mod tempdb_resources;
mod times;
mod timescale_policies;
use super::case_reading::{Claimed, Ran, TakingPart, only_the_retainer};
use super::test_support::{CAPTURE_CHECK, CaptureFinding};
use super::*;
use culprit_core::evidence::CommittedRange;
use culprit_core::evidence::ObjectRecoveryReader;

use crate::capture_fixtures::ReadOnlyFixture;
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::delivery::object_store::transport::ObjectRead;
use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
use culprit_evidence::delivery::recovery::reopen;
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicUsize, Ordering};

const RECORDED_AT: &str = "2020-01-01T12:02:00Z";
const QUERY_FAMILIES: &[EvidenceFamily] = &[
    EvidenceFamily::QueryDefinitions,
    EvidenceFamily::PlanDefinitions,
    EvidenceFamily::QueryRuntime,
    EvidenceFamily::QueryWaits,
];
fn display() -> DerivedDisplayContext {
    DerivedDisplayContext {
        connection_alias: "Explicit warehouse alias".into(),
        environment: None,
        database_name: None,
    }
}
fn policy(too_large: bool) -> ChecksSynthesizer {
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_check_in(
        Arc::new(CaptureFinding { too_large }),
        culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
    );
    ChecksSynthesizer::new_in(
        Arc::new(pipeline),
        "warehouse-controlled-rules-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}

// Delegation changes only observation/omission timing. Encoding, namespace, proofs, decoder and EOF stay real.
struct ReadStore {
    inner: Arc<dyn AnalyticalReadStore>,
    requests: AtomicUsize,
    omitted_batch: Option<String>,
}
#[async_trait::async_trait]
impl AnalyticalReadStore for ReadStore {
    fn destination(&self) -> &str {
        self.inner.destination()
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.inner.catalog()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.inner.logical_values(stream, row)
    }
    async fn audit_membership(&self, range: &dyn RangeProof, bytes: usize) -> Result<usize> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.inner.audit_membership(range, bytes).await
    }
    async fn publication_rows(&self, range: &dyn RangeProof, bytes: usize) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.inner.publication_rows(range, bytes).await
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        bytes: usize,
    ) -> Result<AnalyticalReadPage> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let mut page = self.inner.rows(range, batch, after, until, bytes).await?;
        if self.omitted_batch.as_deref() == Some(batch) && after == 0 && !page.rows.is_empty() {
            page.rows.remove(0);
            page.response_bytes = serde_json::to_vec(&page.rows).unwrap().len();
        }
        Ok(page)
    }
}
struct ReadObjects {
    inner: Arc<dyn ObjectReadTransport>,
    requests: AtomicUsize,
    native_payloads: AtomicUsize,
}
#[async_trait::async_trait]
impl ObjectReadTransport for ReadObjects {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if is_payload_key(key) {
            self.native_payloads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(key).await
    }
}
struct Warehouse {
    range: CommittedRange,
    reader: EvidenceReader,
    recovery: ObjectRecoveryReader,
    store: Arc<ReadStore>,
    objects: Arc<ReadObjects>,
}
impl Warehouse {
    async fn open(fixture: ReadOnlyFixture, omit_runtime: bool) -> Self {
        assert_eq!(fixture.manifest.source_queries, 0);
        let omitted_batch = omit_runtime.then(|| {
            fixture
                .manifest
                .batches
                .iter()
                .find(|batch| batch.stream == TelemetryStream::QueryRuntime)
                .unwrap()
                .batch_id
                .clone()
        });
        let objects = Arc::new(ReadObjects {
            inner: fixture.transport(),
            requests: AtomicUsize::new(0),
            native_payloads: AtomicUsize::new(0),
        });
        let recovery = ObjectRecoveryReader::open(objects.clone(), fixture.contract).await.unwrap();
        let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
        let store = Arc::new(ReadStore { inner: fixture.store, requests: AtomicUsize::new(0), omitted_batch });
        let reader = EvidenceReader::new(store.clone(), Arc::new(ProjectionIndexes::new(objects.clone())));
        Self { range, reader, recovery, store, objects }
    }
    async fn read(&self, families: &[EvidenceFamily]) -> EvidenceCapture {
        self.reader.read_capture(&self.range, families, EvidenceReadBudget::default(), None).await.unwrap()
    }
    async fn read_with_native_payloads(
        &self,
        families: &[EvidenceFamily],
        recovery_payloads: RecoveryPayloadBudget,
    ) -> Result<EvidenceCapture> {
        self.reader
            .read_capture(
                &self.range,
                families,
                EvidenceReadBudget { recovery_payloads: Some(recovery_payloads), ..Default::default() },
                Some(&self.recovery),
            )
            .await
    }
    fn work(&self) -> (usize, usize, usize) {
        (
            self.store.requests.load(Ordering::SeqCst),
            self.objects.requests.load(Ordering::SeqCst),
            self.objects.native_payloads.load(Ordering::SeqCst),
        )
    }
}

async fn hydrate(warehouse: &Warehouse, family: EvidenceFamily) -> EvidenceCapture {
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

#[tokio::test]
async fn authenticated_query_original_uses_same_gold_rules_english_and_display_without_any_read_work() {
    let (source, rows) = crate::capture_fixtures::queries::query_evidence();
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source.clone(), rows).await, false).await;
    let capture = warehouse.read(QUERY_FAMILIES).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!((capture.metrics().recovery_objects, capture.metrics().recovery_bytes), (0, 0));
    let before = warehouse.work();
    let metrics = serde_json::to_value(capture.metrics()).unwrap();
    let policy = policy(false);
    let output = culprit_model::i18n::scope("ro", || {
        let before_language = culprit_model::i18n::current().code.clone();
        let output = policy.synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        assert_eq!(culprit_model::i18n::current().code, before_language);
        output
    });
    // Equality with the existing private pure entry keeps adapter conversion, output cap and catalog policy singular.
    let original = capture.verified_original().unwrap();
    let expected = policy.analyze_originals(&[&original], RECORDED_AT, &display(), vec![]).unwrap();
    assert_eq!(serde_json::to_value(&output).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(output.description.inputs[0].capture, *original.original());
    assert_eq!(output.description.recorded_at, canonical_time(RECORDED_AT).unwrap());
    assert_eq!(output.description.language, "en");
    assert_eq!(output.description.rules_version, "warehouse-controlled-rules-1");
    let finding = output.findings.iter().find(|row| row.finding.check == "controlled-capture").unwrap();
    assert_eq!(finding.display, display());
    assert!(!output.description.finding_evaluations.checks.is_empty());
    assert_eq!(warehouse.work(), before, "pure synthesis has no store/recovery/source owner");
    assert_eq!(serde_json::to_value(capture.metrics()).unwrap(), metrics);
    assert_eq!(capture.source(), &source);
    assert!(!serde_json::to_string(&output).unwrap().contains("fixture-private-literal"));
    output.validate().unwrap();
}

/// Five runs of one statement took five seconds between 06:00 and 07:00.
fn recorded_hour() -> (CollectionDescription, Vec<TelemetryRecord>) {
    use crate::capture_fixtures::{queries::query_runtime_fragments_for, window::hash_queries};
    use culprit_model::runtime_measurement::RuntimeMetricKey;
    let (source, mut rows) = query_runtime_fragments_for(culprit_portable_roster::engine_ids::MSSQL, false);
    for row in &mut rows {
        if let TelemetryRecord::QueryRuntime(runtime) = row {
            let duration = runtime.metrics.iter_mut().find(|metric| metric.key == RuntimeMetricKey::Duration);
            duration.unwrap().average = Some(1_000_000.0);
        }
    }
    hash_queries(&source, &mut rows, "0A");
    (source, rows)
}

#[tokio::test]
async fn an_analyzed_hour_comes_with_its_statements() {
    let (source, rows) = recorded_hour();
    let capture = ReadOnlyFixture::capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", QUERY_FAMILIES).await;
    let original = capture.verified_original().unwrap();
    let hours =
        policy(false).replay(&[&original], RECORDED_AT, &display(), vec![], EarlierAnalyses::default()).unwrap().hours;
    let [AnalyzedHour { page: hour, .. }] = &hours[..] else { panic!("one interval") };
    assert_eq!(
        (&hour.scope, &hour.source),
        (&original.source().target.telemetry_id().unwrap(), &original.source().source)
    );
    assert_eq!(hour.hour, UtcHour::containing(&UtcInstant::parse("2020-01-01T06:00:00Z").unwrap()));
    assert!(hour.is_valid() && hour.is_whole());
    let elapsed = |is_wanted: fn(&CauseSubject) -> bool| {
        let time = LedgerMeasure::Work(WorkMeasure::Elapsed);
        let entries = hour.entries.iter().filter(|(key, _)| key.measure == time && is_wanted(&key.subject));
        entries.map(|(_, value)| value.size()).collect::<Vec<_>>()
    };
    assert_eq!(elapsed(|subject| *subject == CauseSubject::Database), [5_000.0]);
    assert_eq!(elapsed(|subject| matches!(subject, CauseSubject::Statement { .. })), [5_000.0]);
}

#[tokio::test]
async fn a_finding_says_how_much_the_hours_before_had() {
    let (source, rows) = recorded_hour();
    let capture = ReadOnlyFixture::capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", QUERY_FAMILIES).await;
    let original = capture.verified_original().unwrap();
    let policy = policy(false);
    let replay = |earlier: Option<&EarlierPages>| {
        let (originals, display) = ([&original], display());
        let earlier = EarlierAnalyses { hours: earlier, ..EarlierAnalyses::default() };
        let replayed = policy.replay(&originals, RECORDED_AT, &display, vec![], earlier).unwrap();
        let mut shares = replayed.diagnosis.findings.iter().flat_map(|row| &row.case.impact.shares);
        let time = shares.find(|share| share.measure == WorkMeasure::Elapsed).unwrap();
        (time.earlier.clone(), replayed.hours)
    };
    let (unasked, hours) = replay(None);
    assert_eq!(unasked, None);
    let page = &hours[0].page;
    let before = (1..=3).map(|before| HourPage { hour: page.hour.earlier(before), ..page.clone() }).collect();
    let before = EarlierPages { hours: before, ..Default::default() };
    let (earlier, same) = replay(Some(&before));
    let expected = EarlierHours {
        compared: HourCompared::Usual,
        hours: 24,
        read: 3,
        in_incident: 0,
        so_far: None,
        highest: 5_000.0,
        last: None,
    };
    assert_eq!((earlier, same), (Some(expected), hours));
    assert_eq!(replay(Some(&EarlierPages::default())).0.unwrap().compared, HourCompared::TooFewHours);
}

/// The findings of a capture as they're read back from the warehouse. Nothing of what was published is missing there.
async fn arrived(capture: &EvidenceCapture, policy: &ChecksSynthesizer) -> Vec<DerivedFinding> {
    published(capture.source(), policy.synthesize_captures(capture, &[], RECORDED_AT, &display()).unwrap()).await
}

/// The same for findings that somebody else made from this source.
async fn published(source: &CollectionDescription, output: DerivedDiagnosis) -> Vec<DerivedFinding> {
    let CollectionDescription { target, partition, .. } = source.clone();
    let derived = CollectionDescription {
        target,
        partition,
        source: DERIVED_DIAGNOSIS_SOURCE.into(),
        observation: SourceObservation::DerivedDiagnosis(Box::new(output.description.clone())),
        continuity: SourceContinuity::Unverified,
    };
    let published = output.findings.clone();
    let records: Vec<TelemetryRecord> = output.into_records().collect();
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(derived, records).await, false).await;
    let read = warehouse.read(&[EvidenceFamily::DerivedFindings]).await;
    assert!(read.is_read_complete(), "{:?}", read.gaps());
    let rows = read.records().iter().map(|row| &row.row().record);
    let arrived: Vec<_> = rows
        .map(|row| match row {
            TelemetryRecord::DerivedFinding(finding) => finding.as_ref().clone(),
            _ => panic!("only findings were read"),
        })
        .collect();
    assert_eq!(arrived, published);
    arrived
}

#[tokio::test]
async fn a_statement_arrives_in_the_warehouse_with_its_ids_and_without_the_values_of_its_text() {
    let (source, mut rows) = recorded_hour();
    let text = "SELECT value FROM orders WHERE state = 9264 AND note = 'fixture-private-literal'";
    for row in &mut rows {
        if let TelemetryRecord::QueryDefinition(query) = row {
            query.source_text_bytes = Some(text.len().to_string());
            query.sql = DefinitionPayload::from_redacted_text(text.into());
        }
    }
    let capture = ReadOnlyFixture::capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", QUERY_FAMILIES).await;
    let arrived = arrived(&capture, &policy(false)).await;
    let case = &arrived.iter().find(|row| !row.case.impact.shares.is_empty()).unwrap().case;
    let known = case.participants.entries[0].statements[0].statement();
    let Some(DerivedHistoryMatch::Recorded { family, .. }) = &known.history else { panic!("{known:?}") };
    let [member] = &family.members[..] else { panic!("{family:?}") };
    assert_eq!(
        (member.query.query_id.as_str(), member.plans[0].plan_id.as_str()),
        ("native-query-17", "native-plan-42")
    );
    let shares = &case.impact.shares;
    assert!(shares.iter().any(|share| share.measure == WorkMeasure::Elapsed && share.own == 5_000.0), "{shares:?}");
    let wire = serde_json::to_string(&arrived).unwrap();
    for value in ["fixture-private-literal", "= 9264"] {
        assert!(text.contains(value) && !wire.contains(value), "{value}");
    }
}

#[tokio::test]
async fn missing_verified_rows_remain_partial_and_do_not_read_native_recovery_as_a_fallback() {
    let (source, rows) = crate::capture_fixtures::queries::query_evidence();
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, true).await;
    let capture = warehouse.read(QUERY_FAMILIES).await;
    assert!(!capture.is_read_complete());
    assert!(capture.gaps().iter().any(|gap| gap.reason == culprit_protocol::EvidenceGapReason::MissingRows));
    let before = warehouse.work();
    let output = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert!(!output.description.input_read_complete);
    assert!(!output.description.limitations().is_empty());
    assert!(!output.description.finding_evaluations.assessments.is_empty());
    assert_eq!(warehouse.work(), before);
    assert_eq!(before.2, 0);
    output.validate().unwrap();
}

#[tokio::test]
async fn caller_row_and_query_limits_refuse_before_an_authenticated_analysis_handle_exists() {
    let (source, rows) = crate::capture_fixtures::queries::query_evidence();
    let row_count = rows.len() as u32;
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
    let error = warehouse
        .reader
        .read_capture(
            &warehouse.range,
            QUERY_FAMILIES,
            EvidenceReadBudget { max_rows: row_count - 1, ..Default::default() },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert_eq!(warehouse.store.requests.load(Ordering::SeqCst), 0);
    let error = warehouse
        .reader
        .read_capture(
            &warehouse.range,
            QUERY_FAMILIES,
            EvidenceReadBudget { max_queries: 2, max_rows: row_count, ..Default::default() },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert_eq!(warehouse.store.requests.load(Ordering::SeqCst), 2);
    assert_eq!(warehouse.objects.native_payloads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn explicit_policy_rejects_duplicate_originals_and_bad_metadata_and_counts_what_has_no_room_without_rebinding() {
    let (source, rows) = crate::capture_fixtures::queries::query_evidence();
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
    let capture = warehouse.read(QUERY_FAMILIES).await;
    let before = warehouse.work();
    assert!(
        ChecksSynthesizer::new_in(
            Arc::new(culprit_core::analysis::Pipeline::builtin()),
            "\n",
            std::sync::Arc::new(culprit_portable_roster::builtin_roster())
        )
        .is_err()
    );
    let policy = policy(false);
    assert!(policy.synthesize_captures(&capture, &[&capture], RECORDED_AT, &display()).is_err());
    assert!(policy.synthesize_captures(&capture, &[], "unknown-time", &display()).is_err());
    let mut invalid_display = display();
    invalid_display.connection_alias.clear();
    assert!(policy.synthesize_captures(&capture, &[], RECORDED_AT, &invalid_display).is_err());
    let oversized = vec![&capture; MAX_DERIVED_CAPTURES];
    let error = policy.synthesize_captures(&capture, &oversized, RECORDED_AT, &display()).unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    let answer = self::policy(true).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert!(answer.findings.iter().all(|row| row.finding.check != CAPTURE_CHECK));
    assert_eq!(answer.description.left_out.unwrap().findings[CAPTURE_CHECK], 2);
    assert_eq!(warehouse.work(), before);
}

#[tokio::test]
async fn retained_revision_projects_incident_history_without_an_outbox_or_current_source() {
    let (source, rows) = crate::capture_fixtures::diagnostics::diagnostic_evidence_cases().remove(0);
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
    let capture = warehouse.read(&[EvidenceFamily::OperationalSamples]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let before = warehouse.work();
    let output = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert_eq!(output.incidents.len(), 1);
    assert_eq!(output.description.output_coverage.incidents, DerivedOutputCoverage::Evaluated);
    assert_eq!(output.incidents[0].entry.original.as_ref(), Some(&output.incidents[0].revision_reference));
    assert!(output.incidents[0].case.participants.is_empty());
    assert_eq!(output.incidents[0].case.status, DerivedAttributionStatus::Unestablished);
    assert_eq!(warehouse.work(), before);
    output.validate().unwrap();
}

fn settings_source(
    primary: &CollectionDescription,
    at: &str,
    value: &str,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let mut source = primary.clone();
    source.source = "controlled-retained-settings".into();
    source.partition = SourcePartition::Target;
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: at.into(),
        observed_until: at.into(),
        records: 1,
        sources: vec![StateSourceCoverage::observed(
            culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
            1,
            true,
        )],
    });
    let rows = vec![TelemetryRecord::Setting(SettingObservation {
        source: culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
        namespace: "sys.database_scoped_configurations".into(),
        name: "MAXDOP".into(),
        scope: MeasurementScope::Database,
        nature: SettingNature::Configuration,
        value: Some(value.into()),
        value_in_use: None,
        value_for_secondary: None,
        unit: None,
        native_context: None,
        native_source: None,
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    })];
    (source, rows)
}
#[tokio::test]
async fn independent_catalog_originals_keep_same_scope_clocks_and_changes_while_foreign_context_is_withheld() {
    let original = crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original();
    let primary = Warehouse::open(
        ReadOnlyFixture::capture_at(
            original.source.clone(),
            original.records,
            1,
            "2020-01-01T12:01:00Z",
            "2020-01-01T12:01:01Z",
        )
        .await,
        false,
    )
    .await;
    let primary_capture = primary.read(QUERY_FAMILIES).await;
    let (source, rows) = settings_source(&original.source, "2020-01-01T10:00:00Z", "0");
    let previous = Warehouse::open(
        ReadOnlyFixture::capture_at(source, rows, 2, "2020-01-01T10:00:00Z", "2020-01-01T10:00:01Z").await,
        false,
    )
    .await;
    let previous_capture = previous.read(&[EvidenceFamily::SettingObservations]).await;
    for foreign in [false, true] {
        let (mut source, rows) = settings_source(&original.source, "2020-01-01T11:00:00Z", "8");
        if foreign {
            let CollectionTarget::Database(database) = &mut source.target else { panic!() };
            database.incarnation = Some("foreign-database-incarnation".into());
        }
        let current = Warehouse::open(
            ReadOnlyFixture::capture_at(source, rows, 3, "2020-01-01T11:00:00Z", "2020-01-01T11:00:01Z").await,
            false,
        )
        .await;
        let current_capture = current.read(&[EvidenceFamily::SettingObservations]).await;
        assert!(
            primary_capture.is_read_complete()
                && previous_capture.is_read_complete()
                && current_capture.is_read_complete()
        );
        let before = (primary.work(), previous.work(), current.work());
        let output = policy(false)
            .synthesize_captures(&primary_capture, &[&previous_capture, &current_capture], RECORDED_AT, &display())
            .unwrap();
        assert_eq!(output.description.inputs.len(), 3);
        assert_eq!(output.changes.len(), usize::from(!foreign));
        if foreign {
            assert!(output.description.context_issues.contains(&DerivedContextIssue::UnqualifiedCatalogScope));
            assert!(matches!(
                output.description.output_coverage.changes,
                DerivedOutputCoverage::ContextUnavailable { .. }
            ));
        } else {
            assert_eq!(output.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
            assert_eq!(
                output.description.change_evaluations[0],
                DerivedChangeEvaluation::Settings {
                    previous_input: 1,
                    current_input: 2,
                    observed_after: canonical_time(previous_capture.collected_from()).unwrap(),
                    observed_until: canonical_time(current_capture.collected_until()).unwrap(),
                }
            );
            assert_eq!(output.changes[0].change.source, EventSource::Scans);
            assert_eq!(output.changes[0].change.object.as_deref(), Some("MAXDOP"));
        }
        assert_eq!((primary.work(), previous.work(), current.work()), before);
        output.validate().unwrap();
    }
}

#[tokio::test]
async fn materialized_gold_is_not_promoted_to_an_original_native_analysis_input() {
    let (source, rows) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_evidence_cases().remove(0);
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
    let capture = warehouse.read(&[EvidenceFamily::DerivedIncidents]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let before = warehouse.work();
    let error = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(warehouse.work(), before);
}

#[tokio::test]
async fn archived_membership_failures_explain_the_native_verdict_and_recovery_without_query_attribution() {
    use crate::capture_fixtures::{
        galera::{GaleraCase, galera_evidence},
        group_replication::{GroupReplicationCase, group_replication_evidence},
    };

    for (source, rows) in [
        galera_evidence(GaleraCase::NonPrimary),
        galera_evidence(GaleraCase::Disconnected),
        group_replication_evidence(GroupReplicationCase::MemberError),
        group_replication_evidence(GroupReplicationCase::Unreachable),
    ] {
        let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
        let capture = hydrate(&warehouse, EvidenceFamily::OperationalSamples).await;
        let original = capture.verified_original().unwrap();
        let references =
            (0..original.records().len()).map(|index| original.reference(index).unwrap()).collect::<Vec<_>>();
        let rows = references
            .iter()
            .zip(original.records())
            .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.row().record })
            .collect::<Vec<_>>();
        let update =
            observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], RECORDED_AT).unwrap();
        assert_eq!(update.revisions.len(), 1);
        let episode = update.revisions[0].episode.finish_original_observation_planning().unwrap();
        let DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Provider { incident }, ..
        } = &episode.signal
        else {
            panic!("expected a native provider failure")
        };
        let report = explanations::IncidentExplanations::new(&[&original])
            .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
            .unwrap();
        assert!(report.blames_no_statement());
        let (native, report) = (incident.native(), report.explanation);
        assert_eq!(report.claims, [(DerivedClaimKind::Observed, native.title())]);
        assert_eq!(report.action, Some(native.guidance()));
        assert_eq!(report.verify, Some(native.verification()));
    }
}

/// The same request was slow and may be responsible: its statement waited, and the plan that was kept for it has the
/// problem. Nobody else took part.
#[cfg(feature = "mssql")]
fn its_own_plan_is_a_candidate(incident: &DerivedIncident) {
    use culprit_protocol::derived_diagnosis::participants::{
        DerivedParticipantStatement as Statement, DerivedStatementSupport,
    };
    let [request] = incident.case.participants.entries.as_slice() else { panic!("{:?}", incident.case.participants) };
    assert!(request.is(Role::Affected) && request.is(Role::Contributor));
    assert!(request.statements.iter().any(|known| matches!(known, Statement::Suffered { .. })));
    let reasons = request.statements.iter().find_map(|known| match known {
        Statement::Supported { statement, support } if statement.sql.is_available() => {
            Some(support.iter().map(|reason| &reason.why).collect::<Vec<_>>())
        }
        _ => None,
    });
    assert_eq!(reasons, Some(vec![&DerivedStatementSupport::OwnPlan]));
    assert!(!request.is_responsible(), "a plan that was kept later is no proof of the one that ran");
}
