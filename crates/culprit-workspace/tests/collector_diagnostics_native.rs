use crate::capture_fixtures::mssql_test_ext::{ActivityWaitFocusResult, MssqlDiagnosticFocus};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_model::{
    CaptureIdentity, coverage::StateSourceCoverage, identity::NativeIdentity, plan::DefinitionPayload,
    time::SourceContinuity,
};
use culprit_model::{ErrorDetail, Result};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_native_collector::collector::diagnostics::test_support::*;
use culprit_native_collector::collector::diagnostics::{DiagnosticPolicies, analyze_pending};
use culprit_native_collector::collector::outbox::{DiagnosticInput, Outbox};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticAnalysisStatus,
    DiagnosticLifecycle, OutboxLimits, SourceShutdown,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue, MIN_ACTIVITY_POLL_SECONDS},
};
use tokio_util::sync::CancellationToken;
mod blocking;
mod originals;
mod partitions;
mod planning;
mod recovery;
mod task_holders;
mod transition;
use crate::capture_fixtures::activity::activity_evidence_cases;
use crate::capture_fixtures::activity::activity_observation;
use culprit_admission::SourceGate;
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_native_collector::collector::capture::SourceFactory;
use culprit_native_collector::collector::capture::collect_diagnosed;
use culprit_read::{FrozenSource, ObservationReader};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

fn capture_admission()
-> Arc<dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
{
    Arc::new(culprit_portable_roster::builtin_roster())
}

#[derive(Default)]
struct NativeCalls {
    opened: AtomicU32,
    observed: AtomicU32,
    verified: AtomicU32,
    closed: AtomicU32,
}
impl NativeCalls {
    fn counts(&self) -> [u32; 4] {
        [&self.opened, &self.observed, &self.verified, &self.closed].map(|count| count.load(Ordering::SeqCst))
    }
}

#[derive(Clone)]
struct Frame {
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
}
struct Factory {
    frame: Frame,
    calls: Arc<NativeCalls>,
    question: Option<DiagnosticInvestigationIntent>,
}
struct Reader {
    frame: Frame,
    calls: Arc<NativeCalls>,
    queries: u32,
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        capture_admission()
    }
    fn investigation_intent(&self) -> Option<&DiagnosticInvestigationIntent> {
        self.question.as_ref()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.calls.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(FrozenSource::new(
            Reader { frame: self.frame.clone(), calls: self.calls.clone(), queries: 0 },
            request,
        )?))
    }
}
#[async_trait::async_trait]
impl ObservationReader<BuiltinCaptureFiles> for Reader {
    async fn observe(&mut self, _: &CollectionRequest) -> Result<FrozenObservation> {
        self.queries += 1;
        self.calls.observed.fetch_add(1, Ordering::SeqCst);
        Ok(FrozenObservation { description: self.frame.source.clone(), records: self.frame.records.clone() })
    }
    async fn verify(&mut self, description: &CollectionDescription) -> Result<bool> {
        self.queries += 1;
        self.calls.verified.fetch_add(1, Ordering::SeqCst);
        Ok(*description == self.frame.source)
    }
    fn query_count(&self) -> u32 {
        self.queries
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.calls.closed.fetch_add(1, Ordering::SeqCst);
        SourceShutdown::Quiescent
    }
}

struct Harness {
    root: tempfile::TempDir,
    path: PathBuf,
    outbox: Outbox,
    gate: SourceGate,
    calls: Arc<NativeCalls>,
    policies: DiagnosticPolicies,
    /// What the next capture is to answer.
    question: Option<DiagnosticInvestigationIntent>,
}
impl Harness {
    async fn new() -> Self {
        Self::with_recovery_store(None).await
    }
    async fn with_recovery_store(store_id: Option<&str>) -> Self {
        culprit_admission::durable_fs::skip_the_disk();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let mut outbox = match store_id {
            Some(id) => Outbox::create_remote(capture_admission(), &path, OutboxLimits::default(), id),
            None => Outbox::create(capture_admission(), &path, OutboxLimits::default()),
        }
        .unwrap();
        outbox.recover().await.unwrap();
        let inventory = FleetInventory {
            targets: vec![FleetTarget {
                id: "database".into(),
                connection: "fixture".into(),
                subject: CollectionSubject::Database,
                shard: "shard".into(),
                admission_group: "instance".into(),
                schedules: vec![FleetSchedule {
                    id: "baseline".into(),
                    every_seconds: MIN_ACTIVITY_POLL_SECONDS,
                    jitter_seconds: 0,
                    collection: ScheduledCollection::Activity { policy: ActivityPolicy::default() },
                    budget: CollectionBudget::default(),
                }],
            }],
        };
        Self {
            root,
            path,
            outbox,
            gate: SourceGate::default(),
            calls: Arc::new(NativeCalls::default()),
            policies: DiagnosticPolicies::from_inventory(&inventory, "shard").unwrap(),
            question: None,
        }
    }
    async fn capture(&mut self, frame: Frame) -> CaptureIdentity {
        self.capture_with_budget(
            frame,
            CollectionBudget {
                max_queries: 2,
                max_pages: 4,
                max_snapshot_rows: 4,
                page_rows: 1,
                page_bytes: 128 * 1024,
                total_bytes: 4 * 1024 * 1024,
                ..Default::default()
            },
        )
        .await
    }
    async fn capture_with_budget(&mut self, frame: Frame, budget: CollectionBudget) -> CaptureIdentity {
        let selection = match &frame.source.observation {
            SourceObservation::Activity { header: None, .. } => CollectionSelection::plain_activity(),
            SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                CollectionSelection::focused_blocking(result.focus.clone())
            }
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::FocusedPageWaitScope {
                        result,
                        ..
                    })),
                ..
            } => CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                result.focus.clone(),
            ),
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageWaitTargetsScope {
                        original_activity: Some(activity),
                        ..
                    })),
                ..
            } => {
                let original = self
                    .outbox
                    .diagnostic_input(&activity.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
                    .await
                    .unwrap();
                let frame = original.activity_frame().unwrap();
                crate::capture_fixtures::page_wait_tasks_selection(
                    activity.clone(),
                    Box::new(frame.context().clone()),
                    MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap().longest_waits(),
                )
            }
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageWaitTargetsScope {
                        ..
                    })),
                ..
            } => CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::PageWaitTargets,
            ))),
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageTaskHoldersScope {
                        focus,
                        ..
                    })),
                ..
            } => crate::capture_fixtures::page_task_holders_selection(focus.clone()),
            observation if observation.snapshot().is_some() => {
                CollectionSelection::plain_snapshot(observation.snapshot().unwrap().dataset)
            }
            SourceObservation::QueryHistory(history) => CollectionSelection::QueryHistory {
                from: history.interval.from.clone(),
                until: history.interval.until.clone(),
            },
            _ => panic!("the controller fixture captures frozen observations only"),
        };
        let request = CollectionRequest {
            subject: match &frame.source.target {
                CollectionTarget::ConfiguredConnection(_) => {
                    panic!("native fixture cannot represent collector control")
                }
                CollectionTarget::Database(_) => CollectionSubject::Database,
                CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
            },
            selection,
            budget: self.question.as_ref().map_or(budget, |question| question.qualification.budget().clone()),
        };
        let factory = Factory { frame, calls: self.calls.clone(), question: self.question.take() };
        let mut lease = self.outbox.reserve("fixture", &request).await.unwrap();
        let identity = lease.identity().clone();
        let directory = lease.directory().to_owned();
        let captured = collect_diagnosed(
            &self.gate,
            &factory,
            request,
            &directory,
            identity.clone(),
            &CancellationToken::new(),
            Some(&mut lease),
        )
        .await
        .unwrap();
        let refused_by =
            captured.diagnostic.as_ref().and_then(|refused| refused.locator()).map(|rule| rule.to_string());
        let manifest = captured.manifest;
        assert_eq!((manifest.status, refused_by), (CollectionStatus::Complete, None));
        assert_eq!(manifest.source_queries, 2);
        lease.finish().await.unwrap();
        assert!(!self.gate.is_closed());
        identity
    }
    async fn work(&mut self, limit: u32) -> u32 {
        let native_before = self.calls.counts();
        let processed =
            analyze_pending(&mut self.outbox, &self.policies, &CancellationToken::new(), limit, None).await.unwrap();
        assert_eq!(self.calls.counts(), native_before, "offline analysis must never reopen a native source");
        let status = self.outbox.status(50, None).await.unwrap();
        assert_eq!((status.source_debts, status.unconfirmed_sources, status.unfinished), (0, 0, 0));
        processed
    }
    /// Polls without the wait, two minutes apart, until one of them ends the incident.
    async fn stay_quiet(&mut self, from: u32) -> CaptureIdentity {
        for poll in 0..8 {
            let capture = self.capture(baseline(from + poll * 120, vec![])).await;
            assert_eq!(self.work(1).await, 1);
            let is_over = |one: &DiagnosticEpisode| one.lifecycle == DiagnosticLifecycle::Resolved;
            if self.checkpoint().await.episodes.iter().all(is_over) {
                return capture;
            }
        }
        panic!("sixteen quiet minutes end the incident")
    }
    async fn checkpoint(&self) -> DiagnosticCheckpoint {
        let page = self.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
        assert!(page.next_cursor.is_none());
        assert_eq!(page.checkpoints.len(), 1);
        page.checkpoints.into_iter().next().unwrap()
    }
    async fn focus(&self, capture: &CaptureIdentity) -> ActivityWaitFocus {
        let input = self.outbox.diagnostic_input(&capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
        assert_eq!(input.rows.len(), 1);
        let row = &input.rows[0];
        let TelemetryRecord::Activity(original) = &row.row.record else { panic!() };
        let native = input.source.observation.activity().unwrap();
        let focus = ActivityWaitFocus {
            participant: ActivityRequestFocus {
                database_writable: None,
                partition: culprit_protocol::SourcePartition::Target,
                parent: row.reference.clone(),
                target: input.source.target.clone(),
                source: input.source.source.clone(),
                epoch: native.epoch.clone(),
                original_observed_at: native.at.clone(),
                original: original.as_ref().clone(),
                statement_identity: original.statement_identity.clone(),
            },
            resource: original.wait.as_ref().unwrap().identified_resources[0].clone(),
        };
        assert!(focus.matches_parent(&input.source, original, &row.reference));
        focus
    }
    async fn derived_capture(&self, parent: &CaptureIdentity) -> CaptureIdentity {
        let status = self.outbox.status(50, None).await.unwrap();
        let captures = status
            .entries
            .iter()
            .filter(|entry| {
                matches!(&entry.request.selection, CollectionSelection::Diagnostics { parent: input, .. }
                if input.capture == *parent)
            })
            .collect::<Vec<_>>();
        assert_eq!(captures.len(), 1, "each input has exactly one durable derived capture");
        captures[0].capture.clone()
    }
    async fn revisions(&self, parent: &CaptureIdentity) -> Vec<DiagnosticRevision> {
        let capture = self.derived_capture(parent).await;
        let replay_root = tempfile::tempdir_in(self.root.path()).unwrap();
        let directory = replay_root.path().join("capture");
        let rows = replay(&self.path, &capture, &directory).await;
        rows.into_iter()
            .filter_map(|row| match row.record {
                TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                    ..
                }) => Some(*revision),
                TelemetryRecord::DiagnosticCheckpoint(_) => None,
                _ => panic!("derived diagnostics must not duplicate native activity payloads"),
            })
            .collect()
    }
}

fn clock(second: u32) -> String {
    format!("2020-01-01T12:{:02}:{:02}.000000000Z", second / 60, second % 60)
}
fn participant() -> ActivityObservation {
    let mut row = activity_observation(DefinitionPayload::sql_with_grammar(
        "SELECT payload FROM dbo.orders WHERE tenant_id=9264 AND token='original-private-value'",
        culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL])
            .unwrap()
            .require(&engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    row.elapsed_ms = Some(culprit_model::Counter::new(1_000));
    row.wait = Some(ActivityWait {
        class: None,
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1_000)),
        identified_resources: vec![ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("7:1:4144").qualified("source", "native-wait-resource"),
        }],
        owners: vec![],
        resources: None,
    });
    assert!(row.is_valid());
    row
}
fn baseline(second: u32, rows: Vec<ActivityObservation>) -> Frame {
    let (mut source, _) = activity_evidence_cases().remove(0);
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    native.observed_from = clock(second);
    native.at = clock(second);
    native.observed_until = clock(second + 1);
    native.native_rows = rows.len() as u32;
    native.observations = rows.len() as u32;
    native.coverage = StateSourceCoverage::collected(source.source.clone(), rows.len() as u32);
    Frame { source, records: rows.into_iter().map(TelemetryRecord::from).collect() }
}
fn missing(focus: ActivityWaitFocus, second: u32) -> Frame {
    let source = "focused-native-pages".to_owned();
    Frame {
        source: CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: focus.participant().target.clone(),
            source: source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    observed_from: clock(second),
                    observed_until: clock(second + 1),
                    records: 0,
                    sources: vec![StateSourceCoverage::observed(source, 0, false)],
                },
                culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::FocusedPageWaitScope {
                    result: Box::new(ActivityWaitFocusResult {
                        focus,
                        observed_from: clock(second),
                        observed_until: clock(second + 1),
                        source: FocusSourceState::Matched,
                        request: PageWaitRequestState::Missing,
                        wait: PageWaitRelation::Unqualified,
                        waiters: None,
                    }),
                }),
            ),
        },
        records: vec![],
    }
}
fn refusals(diagnosis: &culprit_core::evidence::CommittedRange) -> Vec<&culprit_protocol::DiagnosisRefusal> {
    let SourceObservation::Diagnostics(description) = &diagnosis.manifest().source.observation else { panic!() };
    description.refusals.iter().collect()
}
async fn replay(path: &Path, capture: &CaptureIdentity, directory: &Path) -> Vec<ExportedRecord> {
    let receipt = Outbox::replay(capture_admission(), path, &capture.observation_id, directory).await.unwrap();
    assert_eq!(receipt.capture, *capture);
    let manifest: CollectionManifest =
        serde_json::from_slice(&std::fs::read(directory.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    manifest
        .files
        .iter()
        .flat_map(|file| {
            std::fs::read_to_string(directory.join(&file.file))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[tokio::test]
async fn a_missing_focused_participant_keeps_original_evidence_and_unresolved_history_after_restart() {
    let mut harness = Harness::new().await;
    let native = harness.capture(baseline(0, vec![participant()])).await;
    assert_eq!(harness.work(1).await, 1);
    let initial = harness.checkpoint().await.episodes.remove(0);
    assert_eq!(initial.analysis, DiagnosticAnalysisStatus::Pending);
    let focus = harness.focus(&native).await;
    let original = harness.outbox.diagnostic_evidence(&focus.participant().parent).await.unwrap();
    let later = harness.capture(missing(focus.clone(), 10)).await;
    assert_eq!(harness.work(1).await, 1);
    let revisions = harness.revisions(&later).await;
    assert_eq!(revisions.len(), 1);
    let episode = &revisions[0].episode;
    assert_eq!(harness.checkpoint().await.episodes, std::slice::from_ref(episode));
    assert_eq!(episode.first, initial.first);
    assert_eq!(episode.latest, initial.latest);
    assert_eq!((episode.lifecycle, &episode.recovery), (DiagnosticLifecycle::Active, &None), "others may wait soon");
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(episode.report.is_none(), "a disappeared participant cannot produce a mapped header report");
    assert_eq!(harness.calls.counts(), [2, 2, 2, 2]);
    let count = harness.outbox.status(50, None).await.unwrap().captures;
    drop(harness.outbox);
    let mut reopened = Outbox::open(capture_admission(), &harness.path).unwrap();
    let recovery = reopened.recover().await.unwrap();
    assert_eq!((recovery.interrupted, recovery.quarantined, recovery.source_debts), (0, 0, 0));
    assert_eq!(reopened.diagnostic_evidence(&focus.participant().parent).await.unwrap(), original);
    let rows = replay(&harness.path, &native, &harness.root.path().join("original-after-restart")).await;
    assert_eq!(rows, vec![original.1]);
    assert_eq!(
        analyze_pending(&mut reopened, &harness.policies, &CancellationToken::new(), 10, None).await.unwrap(),
        0
    );
    assert_eq!(reopened.status(50, None).await.unwrap().captures, count);
    assert_eq!(harness.calls.counts(), [2, 2, 2, 2]);
}

#[tokio::test]
async fn fifteen_quiet_minutes_close_the_question_and_a_later_result_changes_nothing() {
    let mut harness = Harness::new().await;
    let original = harness.capture(baseline(0, vec![participant()])).await;
    assert_eq!(harness.work(1).await, 1);
    let focus = harness.focus(&original).await;
    let first = harness.capture(baseline(120, vec![])).await;
    assert_eq!(harness.work(1).await, 1);
    assert!(harness.revisions(&first).await.is_empty(), "one poll without the wait says nothing");
    let empty = harness.stay_quiet(240).await;
    let revisions = harness.revisions(&empty).await;
    let [ended] = revisions.as_slice() else { panic!("the poll ends one incident") };
    assert_eq!(ended.episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(matches!(ended.episode.recovery, Some(DiagnosticRecoveryProof::CompleteScope { .. })));
    assert_eq!(ended.episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(ended.episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(harness.checkpoint().await.episodes.is_empty());
    let later = harness.capture(missing(focus, 1_200)).await;
    assert_eq!(harness.work(1).await, 1);
    assert!(harness.revisions(&later).await.is_empty());
}

#[tokio::test]
async fn a_delayed_middle_parent_is_authenticated_after_a_newer_baseline_without_rewriting_originals() {
    let mut harness = Harness::new().await;
    let first = harness.capture(baseline(0, vec![participant()])).await;
    assert_eq!(harness.work(1).await, 1);
    let first_focus = harness.focus(&first).await;
    let mut row = participant();
    row.elapsed_ms = Some(culprit_model::Counter::new(20));
    let middle = harness.capture(baseline(10, vec![row.clone()])).await;
    assert_eq!(harness.work(1).await, 1);
    let focus = harness.focus(&middle).await;
    row.elapsed_ms = Some(culprit_model::Counter::new(30));
    let latest = harness.capture(baseline(20, vec![row])).await;
    assert_eq!(harness.work(1).await, 1);
    let latest_focus = harness.focus(&latest).await;
    let before = harness.checkpoint().await.episodes.remove(0);
    assert_eq!(before.first, first_focus.participant.parent);
    assert_eq!(before.latest, latest_focus.participant.parent);
    assert!(before.peak.is_none());
    assert_ne!(focus.participant().parent, before.first);
    assert_ne!(focus.participant().parent, before.latest);
    let later = harness.capture(missing(focus.clone(), 30)).await;
    assert_eq!(harness.work(1).await, 1);
    let revisions = harness.revisions(&later).await;
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].episode.first, before.first);
    assert_eq!(revisions[0].episode.latest, before.latest);
    assert_eq!(revisions[0].episode.revision.get(), 4);
    assert!(revisions[0].inputs.contains(&focus.participant().parent));
    assert_eq!(
        harness.outbox.diagnostic_evidence(&focus.participant().parent).await.unwrap().1.record,
        TelemetryRecord::from(focus.participant.original)
    );
    assert_eq!(harness.checkpoint().await.episodes, [revisions[0].episode.clone()]);
}

#[tokio::test]
async fn a_valid_old_focus_is_acknowledged_without_modifying_a_new_recurrence_or_poisoning_the_queue() {
    let mut harness = Harness::new().await;
    let first = harness.capture(baseline(0, vec![participant()])).await;
    assert_eq!(harness.work(1).await, 1);
    let old_focus = harness.focus(&first).await;
    let ended = harness.checkpoint().await.episodes.remove(0);
    harness.capture(missing(old_focus.clone(), 10)).await;
    assert_eq!(harness.work(1).await, 1);
    harness.stay_quiet(120).await;
    assert!(harness.checkpoint().await.episodes.is_empty());
    harness.capture(baseline(1_200, vec![participant()])).await;
    assert_eq!(harness.work(1).await, 1);
    let recurrence = harness.checkpoint().await.episodes.remove(0);
    assert_ne!(recurrence.first, old_focus.participant.parent);
    let earlier = recurrence.seen_waits().and_then(|case| case.earlier.as_ref()).unwrap();
    assert_eq!((&earlier.id, &earlier.last_seen_at), (&ended.id, &ended.last_seen_at));
    let late = harness.capture(missing(old_focus, 1_210)).await;
    assert_eq!(harness.work(1).await, 1);
    assert!(harness.revisions(&late).await.is_empty());
    assert_eq!(harness.checkpoint().await.episodes, vec![recurrence]);
    assert!(harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
    harness.capture(baseline(1_220, vec![participant()])).await;
    assert_eq!(harness.work(1).await, 1, "an unrelated valid future input must remain processable");
}

#[tokio::test]
async fn cancellation_and_turn_limits_leave_sealed_inputs_pending_without_native_reentry() {
    let mut harness = Harness::new().await;
    let first = harness.capture(baseline(0, vec![participant()])).await;
    let second = harness.capture(baseline(10, vec![participant()])).await;
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(analyze_pending(&mut harness.outbox, &harness.policies, &cancelled, 1, None).await.unwrap(), 0);
    assert_eq!(harness.outbox.status(50, None).await.unwrap().captures, 2);
    assert_eq!(
        harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap().parent.capture,
        first
    );
    assert_eq!(harness.work(1).await, 1);
    assert_eq!(
        harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap().parent.capture,
        second
    );
    assert_eq!(harness.work(1).await, 1);
    assert_eq!(harness.work(1).await, 0);
    assert_eq!(harness.calls.counts(), [2, 2, 2, 2]);
}

mod mysql_metadata_context;
