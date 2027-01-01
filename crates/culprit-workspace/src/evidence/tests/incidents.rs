//! Genuine canonical stage/commit/projection proofs feed the actual database/time service. No native source runs.

use super::{super::IncidentRequest, lifecycle::fixture::Fixture};
use crate::disclosure_probe;
use culprit_core::evidence::CommittedRange;
use culprit_model::plan::digest;
use culprit_model::{
    ComponentVersion, UtcInstant,
    analysis_provenance::AnalysisOrigin,
    coverage::StateSourceCoverage,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedDiagnosisCounts, DerivedDisplayContext, DerivedInputRole,
        DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap,
    },
    error::ErrorDetail,
    error_detail::{CollectionStop, DeliveryProblem},
    time::SourceContinuity,
};
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DamagedRows, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, DiagnosticLifecycle, IncidentDatabaseSelector, IncidentEvidenceAvailability,
    IncidentReadGap, NativeRecordIdentity, PublishedResourceSelector, SourcePartition, TelemetryStream,
    blocking::Contended,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    derived_diagnosis::{
        DERIVED_DIAGNOSIS_SOURCE, DerivedCase, DerivedDiagnosisDescription, DerivedInputReference,
        participants::{DerivedSharedWait, DerivedWaitCount},
    },
    reports::incident_history_report::IncidentHistoryEntry,
};

use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::*;
use serde_json::json;
use std::{collections::BTreeSet, sync::atomic::Ordering};
use tokio_util::sync::CancellationToken;

mod exact_window;
mod questions;
mod unread_log;
mod whole_server;

pub(super) struct Scenario {
    pub(super) fixture: Fixture,
    pub(super) request: IncidentRequest,
    gold: CommittedRange,
    original: DiagnosticEvidenceRef,
    empty: DiagnosticCaptureRef,
}
/// Two recorded revisions of one incident with their originals. Nothing has analyzed them yet.
struct Recorded {
    fixture: Fixture,
    target: CollectionTarget,
    /// An analysis of both. A test changes what differs from it.
    description: DerivedDiagnosisDescription,
    entries: Vec<IncidentHistoryEntry>,
    original: DiagnosticEvidenceRef,
    empty: DiagnosticCaptureRef,
}
impl Recorded {
    async fn analyze(
        &self,
        mut description: DerivedDiagnosisDescription,
        entries: &[IncidentHistoryEntry],
        sequence: u64,
    ) -> CommittedRange {
        description.counts.incidents = entries.len() as u32;
        description.analysis_id = description.expected_analysis_id().unwrap();
        let incidents =
            entries.iter().map(|entry| incident(&description, &self.target, &self.original, entry)).collect();
        let derived =
            DerivedDiagnosis { description: description.clone(), incidents, findings: vec![], changes: vec![] };
        derived.validate().unwrap();
        let source = CollectionDescription {
            target: self.target.clone(),
            partition: SourcePartition::Target,
            source: DERIVED_DIAGNOSIS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::DerivedDiagnosis(Box::new(description)),
        };
        // Nobody has an analysis before the end of what it saw.
        let DerivedDiagnosisDescription { observed_from, observed_until, .. } = derived.description.clone();
        let collected = [observed_from.as_str(), observed_until.as_str()];
        self.fixture.append_collected(source, derived.into_records().collect(), sequence, collected).await
    }
    fn request(&self) -> IncidentRequest {
        let around = "2020-01-01T12:00:00Z";
        let budget = IncidentRequest::default_budget();
        let mut request = IncidentRequest::around(self.target.database().unwrap(), around, budget).unwrap();
        request.recorded_before = "2020-01-01T13:00:00Z".into();
        request
    }
}
fn incident(
    description: &DerivedDiagnosisDescription,
    target: &CollectionTarget,
    original: &DiagnosticEvidenceRef,
    entry: &IncidentHistoryEntry,
) -> DerivedIncident {
    let mut nobody = culprit_checks::case::Case::default();
    nobody
        .share(DerivedSharedWait {
            observed_at: "2020-01-01T12:00:00Z".into(),
            waited_for: Contended::Resource(disclosure_probe::locked_row()),
            object: Some("dbo.orders".into()),
            object_seen_at: None,
            object_kind: None,
            being_changed: None,
            by_type: vec![DerivedWaitCount { wait_type: "LCK_M_U".into(), waiters: 1 }],
            longest_ms: None,
            evidence: vec![original.clone()],
        })
        .unwrap();
    let unknown = nobody.judge(culprit_checks::case::who::LOCK_HOLDER);
    DerivedIncident {
        analysis_id: description.analysis_id.clone(),
        engine: target.engine(),
        database: IncidentDatabaseSelector::of(target).unwrap(),
        display: description.display.clone(),
        entry: entry.clone(),
        original_interval: None,
        trouble: None,
        revision_reference: entry.original.clone().unwrap(),
        victim_summary: entry.title.to_string(),
        earlier: None,
        case: DerivedCase::new(unknown.verdict, Vec::new(), unknown.participants),
        developer_action: entry.next_step.to_string(),
        verification: entry.next_step.to_string(),
        messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages::for_entry(
            entry,
            None,
            None,
            entry.next_step.message(),
        ),
    }
}
pub(super) async fn scenario() -> Scenario {
    published(recorded().await, 100_004).await
}
/// The analysis lasts from its first incident to its last, so also through the hour in which this one was over.
pub(super) async fn scenario_with_a_longer_analysis() -> Scenario {
    let mut recorded = recorded().await;
    recorded.description.observed_from = "2020-01-01T11:00:00Z".into();
    recorded.description.observed_until = "2020-01-01T12:50:00Z".into();
    recorded.description.recorded_at = "2020-01-01T12:51:00Z".into();
    published(recorded, 100_004).await
}
async fn published(recorded: Recorded, sequence: u64) -> Scenario {
    let gold = recorded.analyze(recorded.description.clone(), &recorded.entries, sequence).await;
    let request = recorded.request();
    let Recorded { fixture, original, empty, .. } = recorded;
    let scenario = Scenario { fixture, request, gold, original, empty };
    scenario.list_to_one_reader();
    scenario
}
impl Scenario {
    async fn selector(&self) -> PublishedResourceSelector {
        let database = self.gold.manifest().source.target.database().unwrap();
        let recovery = culprit_core::evidence::ObjectRecoveryReader::open(
            self.fixture.objects.clone(),
            self.fixture.service.contract().clone(),
        )
        .await
        .unwrap();
        PublishedResourceSelector {
            namespace_id: resource_namespace_id(
                self.fixture.service.contract(),
                culprit_evidence::delivery::recovery::RecoveryRead::id(&recovery),
            )
            .unwrap(),
            database: IncidentDatabaseSelector::from_route(database).unwrap(),
        }
    }

    /// The archive answers only the discovery queries that a test expects.
    fn list_to_one_reader(&self) {
        let rows = self.fixture.rows_for(&self.gold, TelemetryStream::DerivedIncidents);
        self.fixture.candidate_pages(vec![rows.clone(), rows]);
    }
}
async fn recorded() -> Recorded {
    let (source, rows) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
    let fixture = Fixture::capture(source.clone(), rows).await;
    let cancellation = CancellationToken::new();
    let mut session = fixture.service.session(IncidentRequest::default_budget(), &cancellation).unwrap();
    let baseline = session.read(&fixture.request.range_id, &[EvidenceFamily::ActivityObservations]).await.unwrap();
    assert!(baseline.is_read_complete());
    let actor = baseline
        .records()
        .iter()
        .find(|row| matches!(&row.row().record,TelemetryRecord::Activity(row) if row.key.request.is_some()))
        .unwrap();
    let original = culprit_evidence::original_projection::references::from_record(&baseline, actor).unwrap();
    let NativeRecordIdentity::Activity(key) = &original.native_key else { panic!() };
    let episode = DiagnosticEpisode::start(
        source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key: key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse(&source.observation.activity().unwrap().at).unwrap(),
        original.clone(),
    )
    .unwrap();
    let first = DiagnosticRevision::between(None, episode, "2020-01-01T12:00:02Z").unwrap().unwrap();
    let mut empty_source = source.clone();
    let source_name = empty_source.source.clone();
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut empty_source.observation
    else {
        panic!()
    };
    let later = chrono::DateTime::parse_from_rfc3339(&frame.at).unwrap() + chrono::Duration::seconds(1);
    frame.at = later.to_rfc3339();
    frame.observed_from = frame.at.clone();
    frame.observed_until = frame.at.clone();
    frame.observations = 0;
    frame.native_rows = 0;
    frame.coverage = StateSourceCoverage::observed(source_name, 0, true);
    let empty_range = fixture.append_capture(empty_source, vec![], 100001).await;
    let empty = capture_ref(&empty_range);
    let mut resolved = first.episode.clone();
    resolved.lifecycle = DiagnosticLifecycle::Resolved;
    resolved.analysis = DiagnosticAnalysisStatus::Unresolved;
    resolved.issue = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    resolved.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: empty.clone() });
    let final_revision =
        DiagnosticRevision::between(Some(&first.episode), resolved, "2020-01-01T12:00:03Z").unwrap().unwrap();
    let first_range = append_revision(&fixture, &source.target, first, original.capture_ref(), 100002).await;
    let final_range = append_revision(&fixture, &source.target, final_revision, empty.clone(), 100003).await;
    let mut session = fixture.service.session(IncidentRequest::default_budget(), &cancellation).unwrap();
    let mut history_entries = Vec::new();
    for range in [&first_range, &final_range] {
        let diagnostic = session.read(&range.manifest().range_id, &[EvidenceFamily::OperationalSamples]).await.unwrap();
        history_entries.extend(crate::collected_resources::incident_history(&diagnostic).unwrap().report.entries);
    }
    let revisions = [&first_range, &final_range].map(capture_ref);
    let description = analysis_of(&source.target, revisions, [original.capture_ref(), empty.clone()]);
    Recorded { fixture, target: source.target, description, entries: history_entries, original, empty }
}
/// An analysis of these revisions and of what was seen for them.
fn analysis_of(
    target: &CollectionTarget,
    revisions: impl IntoIterator<Item = DiagnosticCaptureRef>,
    seen: impl IntoIterator<Item = DiagnosticCaptureRef>,
) -> DerivedDiagnosisDescription {
    let input = |role: DerivedInputRole| move |capture| DerivedInputReference { capture, role, catalog: None };
    let revisions = revisions.into_iter().map(input(DerivedInputRole::Revision));
    let inputs: Vec<_> = revisions.chain(seen.into_iter().map(input(DerivedInputRole::Observation))).collect();
    DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer: ComponentVersion::package("controlled-canonical-synthesis", "1", None),
        rules_version: "1".into(),
        language: "en".into(),
        display: DerivedDisplayContext {
            connection_alias: "saved-alias".into(),
            environment: None,
            database_name: Some(target.database().unwrap().database.clone()),
        },
        recorded_at: ANALYZED_AT.into(),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        judged_read_from: "2020-01-01T12:00:00Z".into(),
        judged_read_until: "2020-01-01T12:00:01Z".into(),
        inputs,
        origin: AnalysisOrigin::ArchivedTelemetry,
        input_read_complete: true,
        counts: DerivedDiagnosisCounts::default(),
        finding_evaluations: Default::default(),
        change_evaluations: vec![],
        context_issues: vec![],
        left_out: None,
        output_coverage: DerivedOutputCoverageSet {
            incidents: DerivedOutputCoverage::Evaluated,
            findings: DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::AnalysisSourceUnavailable },
            changes: DerivedOutputCoverage::ContextUnavailable {
                reason: DerivedOutputGap::CatalogComparisonUnavailable,
            },
        },
    }
}
async fn append_revision(
    fixture: &Fixture,
    target: &CollectionTarget,
    revision: DiagnosticRevision,
    parent: DiagnosticCaptureRef,
    sequence: u64,
) -> CommittedRange {
    let (source, records) = capture_of_revision(target, revision, parent, sequence);
    fixture.append_capture(source, records, sequence).await
}
fn record_of(revision: DiagnosticRevision) -> TelemetryRecord {
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        DIAGNOSTICS_SOURCE,
        revision.id.clone(),
        culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
    ))
}
fn capture_of_revision(
    target: &CollectionTarget,
    revision: DiagnosticRevision,
    parent: DiagnosticCaptureRef,
    sequence: u64,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: revision.controller_version,
        target: target.clone(),
        input: parent.clone(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: revision.episode.retained_in_checkpoint().then(|| revision.episode.clone()).into_iter().collect(),
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    let source = CollectionDescription {
        target: target.clone(),
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            parent,
            controller_version: revision.controller_version,
            step_id: digest(format!("controlled-step-{sequence}").as_bytes()),
            analyzed_at: revision.analyzed_at.clone(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(revision.episode.scope.binding_key().unwrap(), revision.episode.scope.clone())].into(),
        }),
    };
    (source, vec![record_of(revision), TelemetryRecord::DiagnosticCheckpoint(checkpoint)])
}

fn capture_ref(range: &CommittedRange) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: range.manifest().capture.clone(),
        manifest_sha256: range.manifest().capture_manifest_sha256.clone().into(),
        source_scope_id: range.manifest().source.captured_range().unwrap().scope_id,
    }
}
#[tokio::test]
async fn database_around_resolves_exact_revision_ancestry_recovery_and_empty_original_without_manual_hashes_or_native_access()
 {
    let scenario = scenario().await;
    let before = scenario.fixture.profiles.0.lock().unwrap().clone();
    let cancellation = CancellationToken::new();
    let before_queries = scenario.fixture.store.requests.load(Ordering::SeqCst);
    let report = scenario.fixture.service.incident(&scenario.request, &cancellation).await.unwrap();
    assert!(report.discovery_complete, "{:?}", report.gaps);
    assert_eq!(report.incidents.len(), 2);
    assert_eq!(report.history.entries.len(), 2);
    assert_eq!(report.history.entries[1].lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(report.history.entries[0].revision.get(), 1);
    assert_eq!(report.history.entries[1].previous_revision, Some(culprit_protocol::EpisodeRevision::FIRST));
    assert!(report.relationships.iter().any(|link| link.reference.as_ref() == Some(&scenario.original)
        && link.availability == IncidentEvidenceAvailability::Authenticated));
    assert!(report.relationships.iter().any(|link| link.capture == scenario.empty
        && link.reference.is_none()
        && link.availability == IncidentEvidenceAvailability::Authenticated));
    let is_unestablished = |row: &DerivedIncident| row.case.status == DerivedAttributionStatus::Unestablished;
    assert!(report.incidents.iter().all(is_unestablished));
    assert_eq!(*scenario.fixture.profiles.0.lock().unwrap(), before, "native credentials are never requested");
    assert_eq!(scenario.fixture.store.candidate_requests.lock().unwrap().len(), 2);
    assert_eq!(
        report.archive_work.queries,
        (scenario.fixture.store.requests.load(Ordering::SeqCst) - before_queries) as u32,
        "all action warehouse reads, independent of setup reads, are charged"
    );
    let json = serde_json::to_string(&report).unwrap();
    for secret in ["private-diagnostic-host", "native-session-password", "RecipeCostReceipt", "SourceProfileAdmission"]
    {
        assert!(!json.contains(secret));
    }
}

/// The command line, an agent and the archive's viewer all get an incident from this read. The operator's store keeps the
/// hash of a locked row, because nothing else says that two incidents wait for the same one.
#[tokio::test]
async fn only_the_store_has_the_hash_of_the_row_that_an_incident_waits_for() {
    let scenario = scenario().await;
    let rows = scenario.fixture.rows_for(&scenario.gold, TelemetryStream::DerivedIncidents);
    assert!(json!(rows).to_string().contains(disclosure_probe::KEY_HASH));

    let report = scenario.fixture.service.incident(&scenario.request, &CancellationToken::new()).await.unwrap();
    let read = culprit_model::advice_sql::for_any_reader(|| json!(report).to_string());
    assert_eq!(disclosure_probe::violation(&read), None);
    assert!(read.contains(disclosure_probe::LOCKED_ROW) && read.contains("withheld-1"), "{read}");
}
/// How many rows the report calls damaged, and the one moment at which all of them were recorded.
fn damaged_rows(gaps: &[IncidentReadGap]) -> Option<(u32, UtcInstant)> {
    let mut damaged = gaps.iter().filter_map(|gap| match gap {
        IncidentReadGap::DamagedRows { damaged } => Some(damaged),
        _ => None,
    });
    let DamagedRows { rows, from: Some(from), until: Some(until) } = damaged.next()? else { panic!("{gaps:?}") };
    assert!(damaged.next().is_none(), "one sentence tells of all");
    assert_eq!(from, until);
    Some((*rows, UtcInstant::parse(from).unwrap()))
}
fn revisions(report: &culprit_core::IncidentReadReport) -> BTreeSet<u64> {
    report.incidents.iter().map(|incident| incident.entry.revision.get()).collect()
}
const ANALYZED_AT: &str = "2020-01-01T12:01:00Z";
#[tokio::test]
async fn a_changed_original_archive_manifest_shows_no_incident_and_counts_what_is_missing() {
    let scenario = scenario().await;
    // Corrupt the immutable manifest after synthesis, rather than inventing a public row or native authority.
    scenario.fixture.objects.corrupt_manifest_of(&scenario.gold);
    let report = scenario.fixture.service.incident(&scenario.request, &CancellationToken::new()).await.unwrap();
    assert!(report.incidents.is_empty() && report.history.entries.is_empty());
    assert!(!report.discovery_complete);
    assert_eq!(damaged_rows(&report.gaps), Some((2, UtcInstant::parse(ANALYZED_AT).unwrap())));
    let text = crate::presentation::native::incidents(&report);
    assert!(text.contains("2 rows of the archive are damaged and aren't shown here."), "{text}");
    assert_eq!(scenario.fixture.objects.active.load(Ordering::SeqCst), 0);
}
/// The first of two incidents is damaged in the archive. Its original replaces it, and only without that it's missing.
#[tokio::test]
async fn a_damaged_incident_costs_only_itself_and_only_if_its_original_is_damaged_too() {
    for has_original in [true, false] {
        let scenario = scenario().await;
        let fixture = &scenario.fixture;
        fixture.objects.allow_payloads.store(true, Ordering::SeqCst);
        fixture.corrupt_row(&scenario.gold, TelemetryStream::DerivedIncidents, 0, "EpisodeId");
        if !has_original {
            fixture.objects.corrupt_originals_of(&scenario.gold, TelemetryStream::DerivedIncidents);
        }
        let report = fixture.service.incident(&scenario.request, &CancellationToken::new()).await.unwrap();
        assert_eq!(report.discovery_complete, has_original, "{:?}", report.gaps);
        if has_original {
            assert_eq!(revisions(&report), [1, 2].into());
            assert_eq!(damaged_rows(&report.gaps), None);
        } else {
            assert_eq!(revisions(&report), [2].into());
            let collected = UtcInstant::parse(&scenario.gold.manifest().collected_until).unwrap();
            assert_eq!(damaged_rows(&report.gaps), Some((1, collected)));
        }
    }
}
#[tokio::test]
async fn a_damaged_row_of_the_list_hides_no_other_incident() {
    let recorded = recorded().await;
    let gold = recorded.analyze(recorded.description.clone(), &recorded.entries, 100004).await;
    let whole = recorded.fixture.rows_for(&gold, TelemetryStream::DerivedIncidents);
    recorded.fixture.corrupt_row(&gold, TelemetryStream::DerivedIncidents, 0, "RevisionId");
    let damaged = recorded.fixture.rows_for(&gold, TelemetryStream::DerivedIncidents);
    recorded.fixture.candidate_pages(vec![damaged.clone(), damaged]);
    recorded.fixture.restore_rows(&gold, TelemetryStream::DerivedIncidents, whole);

    let report = recorded.fixture.service.incident(&recorded.request(), &CancellationToken::new()).await.unwrap();
    assert_eq!(revisions(&report), [2].into());
    assert_eq!(damaged_rows(&report.gaps), Some((1, UtcInstant::parse(ANALYZED_AT).unwrap())));
}
/// The names of captures cover no digest. So an analysis can name a capture and give another digest for it, while the
/// incident itself names the same capture with the right one. The right one proves only itself.
#[tokio::test]
async fn a_capture_with_the_right_name_and_another_digest_is_not_proven_by_the_right_one() {
    let recorded = recorded().await;
    let mut description = recorded.description.clone();
    let that_ended_it = &mut description.inputs[3].capture;
    assert_eq!(*that_ended_it, recorded.empty);
    that_ended_it.manifest_sha256 = digest(b"another original").into();
    assert_eq!(that_ended_it.key().unwrap(), recorded.empty.key().unwrap());
    let gold = recorded.analyze(description, &recorded.entries, 100004).await;
    let rows = recorded.fixture.rows_for(&gold, TelemetryStream::DerivedIncidents);
    recorded.fixture.candidate_pages(vec![rows.clone(), rows]);

    let report = recorded.fixture.service.incident(&recorded.request(), &CancellationToken::new()).await.unwrap();
    assert_eq!(report.incidents.len(), 2);
    assert!(!report.discovery_complete);
    let mut met = [false; 2];
    for link in report.relationships.iter().filter(|link| link.capture.capture == recorded.empty.capture) {
        let is_right = link.capture.manifest_sha256 == recorded.empty.manifest_sha256;
        assert_eq!(link.availability == IncidentEvidenceAvailability::Authenticated, is_right);
        met[usize::from(is_right)] = true;
    }
    assert_eq!(met, [true; 2]);
}
#[tokio::test]
async fn cancelled_incident_action_does_not_open_discovery_or_native_work() {
    let scenario = scenario().await;
    let before = scenario.fixture.store.requests.load(Ordering::SeqCst);
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let error = scenario.fixture.service.incident(&scenario.request, &cancellation).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(scenario.fixture.store.requests.load(Ordering::SeqCst), before);
    assert_eq!(scenario.fixture.objects.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unpublished_and_missing_gold_rows_remain_partial_without_substituting_current_or_neighboring_originals() {
    for unpublished in [false, true] {
        let scenario = scenario().await;
        if unpublished {
            scenario.fixture.unpublish(&scenario.gold);
        } else {
            scenario.fixture.omit_row(&scenario.gold, TelemetryStream::DerivedIncidents, 0);
        }
        let cancellation = CancellationToken::new();
        let report = scenario.fixture.service.incident(&scenario.request, &cancellation).await.unwrap();
        assert!(!report.discovery_complete);
        assert!(report.gaps.iter().any(|gap| matches!(gap,IncidentReadGap::CandidateUnavailable { gaps,.. } if gaps.iter().any(|gap| gap.reason == if unpublished { EvidenceGapReason::NotPublished } else { EvidenceGapReason::MissingRows }))));
        assert_eq!(report.incidents.len(), if unpublished { 0 } else { 1 });
        assert!(report.incidents.iter().all(|incident| incident.entry.revision.get() == 2));
        if !unpublished {
            assert!(report.gaps.iter().any(
                |gap| matches!(gap,IncidentReadGap::PredecessorNotSelected { revision,.. } if revision.get() == 1)
            ));
        }
    }
}
#[tokio::test]
async fn foreign_database_candidate_is_refused_before_any_original_archive_open() {
    let mut scenario = scenario().await;
    scenario.request.database = IncidentDatabaseSelector::from_key(&digest(b"different saved native route")).unwrap();
    let before = scenario.fixture.objects.reads.lock().unwrap().len();
    let cancellation = CancellationToken::new();
    assert!(scenario.fixture.service.incident(&scenario.request, &cancellation).await.is_err());
    assert_eq!(scenario.fixture.objects.reads.lock().unwrap().len(), before);
}
#[tokio::test]
async fn discovery_and_originals_share_one_query_allowance_with_no_reopen_after_exhaustion() {
    let mut scenario = scenario().await;
    scenario.request.budget.max_queries = 1;
    let before = scenario.fixture.store.requests.load(Ordering::SeqCst);
    let objects = scenario.fixture.objects.reads.lock().unwrap().len();
    let cancellation = CancellationToken::new();
    let error = scenario.fixture.service.incident(&scenario.request, &cancellation).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert_eq!(scenario.fixture.store.requests.load(Ordering::SeqCst), before + 1);
    assert_eq!(scenario.fixture.objects.reads.lock().unwrap().len(), objects);
}
#[tokio::test]
async fn cancellation_during_archive_ancestry_releases_the_existing_pending_owner_and_cannot_return_partial_success() {
    let scenario = scenario().await;
    scenario.fixture.objects.stall.store(true, Ordering::SeqCst);
    let cancellation = CancellationToken::new();
    let reading = scenario.fixture.service.incident(&scenario.request, &cancellation);
    tokio::pin!(reading);
    tokio::select! {
        result = &mut reading => panic!("unexpected completed ancestry: {result:?}"),
        _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => (),
    }
    assert_eq!(scenario.fixture.objects.active.load(Ordering::SeqCst), 1);
    cancellation.cancel();
    let error = reading.await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(scenario.fixture.objects.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn injected_incident_capability_uses_the_same_canonical_assembler_and_default_request_policy() {
    let scenario = scenario().await;
    let resource = scenario.selector().await;
    let cancellation = CancellationToken::new();
    let before_queries = scenario.fixture.store.requests.load(Ordering::SeqCst);
    let report = crate::WarehouseIncidentReader::incident(
        &scenario.fixture.service,
        &resource,
        crate::IncidentTime::Around("2020-01-01T12:00:00Z"),
        &cancellation,
    )
    .await
    .unwrap();
    assert!(report.discovery_complete, "{:?}", report.gaps);
    assert_eq!(report.incidents.len(), 2);
    assert!(report.history.entries.iter().any(|row| row.lifecycle == DiagnosticLifecycle::Resolved));
    assert!(report.relationships.iter().any(|row| row.reference.as_ref() == Some(&scenario.original)));
    assert_ne!(
        report.recorded_before, scenario.request.recorded_before,
        "the facade retains its real original action cutoff"
    );
    assert_eq!(
        report.archive_work.queries,
        (scenario.fixture.store.requests.load(Ordering::SeqCst) - before_queries) as u32
    );
}

#[tokio::test]
async fn an_uncommitted_native_ancestor_keeps_verified_incident_revisions_and_real_resolution_as_partial_history() {
    let scenario = scenario().await;
    let original = scenario.original.clone();
    scenario.fixture.objects.remove_range_index(&scenario.fixture.request.range_id);
    let report = scenario.fixture.service.incident(&scenario.request, &CancellationToken::new()).await.unwrap();
    assert!(!report.discovery_complete);
    assert_eq!(report.incidents.len(), 2, "the actual canonical diagnostic revisions still authenticate");
    assert_eq!(report.history.entries.len(), 2);
    assert!(report.history.entries.iter().any(|entry| entry.lifecycle == DiagnosticLifecycle::Resolved));
    assert!(report.relationships.iter().any(|link| link.capture == original.capture_ref()
        && matches!(&link.availability, IncidentEvidenceAvailability::Unavailable { gaps }
            if gaps.iter().any(|gap| gap.reason == EvidenceGapReason::OriginalNotCommitted))));
    assert!(
        report
            .relationships
            .iter()
            .any(|link| link.capture == scenario.empty
                && link.availability == IncidentEvidenceAvailability::Authenticated),
        "the independently recorded complete empty recovery capture is retained, not synthesized from missing history"
    );
    assert!(report.gaps.iter().any(|gap| matches!(gap, IncidentReadGap::CaptureUnavailable { capture, gaps }
        if *capture == original.capture_ref() && gaps.iter().any(|gap| gap.reason == EvidenceGapReason::OriginalNotCommitted))));
    assert_eq!(scenario.fixture.objects.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn each_revision_is_read_once_however_many_versions_of_the_rules_analyzed_it() {
    use crate::capture_fixtures::analyses_of_a_revision::{CASES, CURRENT};
    use culprit_core::retained_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};
    let minute = |day: i64| format!("2020-01-01T12:{:02}:00Z", 10 + day);
    let version = |rules: &'static str| if rules == CURRENT { BUILTIN_RULES_VERSION } else { rules };
    for case in CASES {
        let recorded = recorded().await;
        let mut candidates = Vec::new();
        for (sequence, saved) in (100_010..).zip(case.saved) {
            let mut description = recorded.description.clone();
            description.analyzer = ChecksSynthesizer::builtin_analyzer();
            description.rules_version = version(saved.rules).into();
            description.recorded_at = minute(saved.day);
            let entry = recorded.entries.iter().find(|entry| entry.revision.get() == saved.revision).unwrap();
            let range = recorded.analyze(description, std::slice::from_ref(entry), sequence).await;
            let rows = recorded.fixture.rows_for(&range, TelemetryStream::DerivedIncidents);
            candidates.push(((saved.revision, range.manifest().range_id.clone()), rows));
        }
        candidates.sort_by(|(left, _), (right, _)| left.cmp(right));
        let page = candidates.into_iter().flat_map(|(_, rows)| rows).collect::<Vec<_>>();
        recorded.fixture.candidate_pages(vec![page.clone(), page]);
        let report = recorded.fixture.service.incident(&recorded.request(), &CancellationToken::new()).await.unwrap();
        let mut found = Vec::new();
        for incident in &report.incidents {
            let revision = &incident.entry.revision_id;
            let entry = report.interpretation(&incident.analysis_id, revision);
            let analysis =
                |saved: &&culprit_core::IncidentAnalysisContext| saved.description.analysis_id == incident.analysis_id;
            let rules = &report.analyses.iter().find(analysis).unwrap().description.rules_version;
            assert_eq!(entry.is_none_or(|entry| entry.by_current_rules), rules == BUILTIN_RULES_VERSION);
            let others = entry.map_or(&[][..], |entry| &entry.others);
            // Only the name of the rules differs, so all of them say the same.
            assert!(others.iter().all(|other| other.same_result), "{}", case.name);
            found.push((incident.entry.revision.get(), rules.clone(), others.len() as u64));
        }
        found.sort();
        let expected =
            case.shown.iter().map(|shown| (shown.revision, version(shown.rules).to_owned(), shown.other_analyses));
        assert_eq!(found, expected.collect::<Vec<_>>(), "{}", case.name);
        let shown = case.shown.iter().map(|shown| shown.rules).collect::<std::collections::BTreeSet<_>>();
        let analyses = report.analyses.iter().map(|analysis| analysis.description.rules_version.as_str());
        assert!(analyses.into_iter().all(|rules| shown.iter().any(|shown| version(shown) == rules)), "{}", case.name);
    }
}
