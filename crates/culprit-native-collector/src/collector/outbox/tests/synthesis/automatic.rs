use super::*;
use crate::collector::synthesis::{
    AutomaticSynthesis, SYNTHESIS_BACKFILL_PAGE, SynthesisCapture, SynthesisContextIssue, SynthesisDeferral,
    SynthesisTurn,
};
use culprit_checks::case::Case;
use culprit_model::{
    ComponentVersion,
    analysis_provenance::AnalysisOrigin,
    coverage::StateSourceCoverage,
    derived_diagnosis::{
        DerivedDiagnosisCounts, DerivedInputRole, DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap,
    },
    error::ReadInterval,
    error_detail::{DeliveryProblem, OutboxProblem},
    limits::OperationGuard,
    plan::digest,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::derived_diagnosis::DerivedFindingEvaluations;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::{
    ActivityPopulation, CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, IncidentDatabaseSelector, OutboxCaptureState, OutboxLimits, SourcePartition, SourceShutdown,
    SourceWorkState, TelemetryStream,
    collector_fleet::ActivityPolicy,
    derived_diagnosis::{
        DerivedCase, DerivedDiagnosisDescription, DerivedInputReference, participants::DerivedParticipant,
    },
};

#[derive(Clone, Debug)]
struct Seen {
    primary: DiagnosticCaptureRef,
    context: Vec<DiagnosticCaptureRef>,
    issues: Vec<SynthesisContextIssue>,
    /// Each with what is wrong and whether its content is the one that was asked for.
    refused: Vec<(DiagnosticCaptureRef, Option<culprit_model::ErrorDetail>, bool)>,
    /// Those of them that would have said what the machines had left, with the time of the read.
    refused_machines: Vec<(DiagnosticCaptureRef, ReadInterval)>,
    primary_rows: usize,
}
struct QueueAnalysis {
    seen: Arc<Mutex<Vec<Seen>>>,
    cancel: Option<Arc<Mutex<Option<OperationGuard>>>>,
}
impl Synthesizer for QueueAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        ComponentVersion::package("queue-controlled-analysis", "1", None)
    }
    fn rules_version(&self) -> &str {
        "queue-controlled-1"
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        self.seen.lock().unwrap().push(Seen {
            primary: input.primary().original().clone(),
            context: input.context().iter().map(|capture| capture.original().clone()).collect(),
            issues: input.context_issues().to_vec(),
            refused: input
                .refused()
                .iter()
                .map(|refused| (refused.capture.clone(), refused.why.detail, refused.is_intact))
                .collect(),
            refused_machines: input
                .refused()
                .iter()
                .filter_map(|refused| Some((refused.capture.clone(), refused.machines_at.clone()?)))
                .collect(),
            primary_rows: input.primary().records().len(),
        });
        let mut description = DerivedDiagnosisDescription {
            analysis_id: String::new(),
            analyzer: self.analyzer(),
            rules_version: self.rules_version().into(),
            language: "en".into(),
            display: input.display().clone(),
            recorded_at: input.recorded_at().into(),
            observed_from: input.primary().collected_from().into(),
            observed_until: input.primary().collected_until().into(),
            judged_read_from: input.primary().collected_from().into(),
            judged_read_until: input.primary().collected_until().into(),
            inputs: input
                .captures()
                .map(|capture| DerivedInputReference {
                    capture: capture.original().clone(),
                    role: DerivedInputRole::Observation,
                    catalog: None,
                })
                .collect(),
            origin: AnalysisOrigin::Collected,
            input_read_complete: true,
            counts: DerivedDiagnosisCounts { incidents: 0, findings: 0, changes: 0 },
            context_issues: input.derived_context_issues(),
            left_out: None,
            finding_evaluations: DerivedFindingEvaluations::default(),
            change_evaluations: vec![],
            output_coverage: DerivedOutputCoverageSet {
                incidents: DerivedOutputCoverage::ContextUnavailable {
                    reason: DerivedOutputGap::NoDiagnosticRevisions,
                },
                findings: DerivedOutputCoverage::ContextUnavailable {
                    reason: DerivedOutputGap::AnalysisSourceUnavailable,
                },
                changes: DerivedOutputCoverage::ContextUnavailable {
                    reason: DerivedOutputGap::CatalogComparisonUnavailable,
                },
            },
        };
        description.analysis_id = description.expected_analysis_id()?;
        if let Some(owner) = &self.cancel {
            drop(owner.lock().unwrap().take());
        }
        let diagnosis = DerivedDiagnosis { description, incidents: vec![], findings: vec![], changes: vec![] };
        Ok(diagnosis.into())
    }
}
fn automatic(seen: Arc<Mutex<Vec<Seen>>>, cancel: Option<Arc<Mutex<Option<OperationGuard>>>>) -> AutomaticSynthesis {
    AutomaticSynthesis::new(Arc::new(QueueAnalysis { seen, cancel }), CompletedCaptureBudget::default()).unwrap()
}
/// The last file of a capture isn't the one that was saved any more.
fn damage(root: &Path, manifest: &CollectionManifest) {
    let file = &manifest.files.last().unwrap().file;
    let path = root.join("captures").join(&manifest.capture.observation_id).join(file);
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b'x');
    fs::write(path, bytes).unwrap();
}
/// What the queue remembers of a capture isn't what it wrote down any more.
async fn change_entry(outbox: &Outbox, capture: &DiagnosticCaptureRef, change: &str) {
    let change = format!("UPDATE synthesis_context_heads SET {change} WHERE observation_id=?1");
    let id = capture.capture.observation_id.clone();
    let changed = outbox.files.run(move || move |files| Ok(files.journal.test_conn().execute(&change, [id]).unwrap()));
    assert_eq!(changed.await.unwrap(), 1);
}
pub(in crate::collector) async fn install(outbox: &mut Outbox, automatic: &AutomaticSynthesis) {
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    outbox.register_automatic_synthesis(automatic, operation.handle(), ()).await.unwrap();
}
pub(in crate::collector) async fn turn(outbox: &Outbox, automatic: &AutomaticSynthesis) -> SynthesisTurn {
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    outbox.delivery().synthesize_pending(automatic, operation.handle(), ()).await.unwrap()
}
/// How many captures got their analysis before nothing was left.
async fn turns(outbox: &Outbox, automatic: &AutomaticSynthesis) -> usize {
    for done in 0.. {
        match turn(outbox, automatic).await {
            SynthesisTurn::Committed { .. } => {}
            SynthesisTurn::Idle => return done,
            other => panic!("{other:?}"),
        }
    }
    unreachable!()
}
async fn backlog(outbox: &Outbox) -> crate::collector::synthesis::SynthesisBacklog {
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    outbox.delivery().synthesis_backlog(operation.handle(), ()).await.unwrap()
}

async fn counts(outbox: &Outbox) -> (u32, u32, u32, u32) {
    outbox.files.run(|||files|{
        Ok(files.journal.test_conn().query_row("SELECT (SELECT count(*) FROM synthesis_jobs),(SELECT count(*) FROM synthesis_processed),(SELECT count(*) FROM synthesized_outputs),(SELECT count(DISTINCT replace(owner,'synthesis:plan:','synthesis:job:')||':'||observation_id) FROM diagnostic_pins WHERE owner LIKE 'synthesis:job:%' OR owner LIKE 'synthesis:plan:%')",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap())
    }).await.unwrap()
}

struct JobChangeAnalysis {
    foreign: bool,
}

impl Synthesizer for JobChangeAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        culprit_core::retained_synthesis::ChecksSynthesizer::builtin_analyzer()
    }

    fn rules_version(&self) -> &str {
        "queue-job-1"
    }

    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        use culprit_synthesis::checks_synthesis::{SynthesisRequest, analyze_originals_in, replay_captures_in};
        let checks = culprit_core::retained_synthesis::ChecksSynthesizer::new(
            Arc::new(culprit_core::analysis::Pipeline::builtin()),
            self.rules_version(),
        )?;
        let roster = culprit_portable_roster::builtin_roster();
        let context = input.context().iter().collect::<Vec<_>>();
        let verify = SynthesisCapture::verified_original;
        let refuse = |capture: &SynthesisCapture, why| Ok(capture.refused(why));
        let mut output =
            replay_captures_in(input.primary(), &context, input.refused(), verify, refuse, |originals, refused| {
                let request = SynthesisRequest {
                    originals,
                    refused,
                    recorded_at: input.recorded_at(),
                    display: input.display(),
                    context_issues: input.derived_context_issues(),
                    roster: &roster,
                    analyzer: self.analyzer(),
                    rules_version: self.rules_version(),
                };
                analyze_originals_in(request, |selection, roster| checks.prepare(selection, roster, Default::default()))
                    .map(|replayed| replayed.diagnosis)
            })?
            .reply;
        let [row] = output.changes.as_mut_slice() else { panic!("one Timescale job event") };
        let event = &mut row.change;
        let job = event.job_execution.as_mut().expect("verified native job");
        assert!(matches!(
            job.reference.native,
            culprit_core::JobExecutionIdentity::Postgres(
                culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleRunIdentity::History(_)
            )
        ));
        if self.foreign {
            // Keep the genuine source receipt and assessment so this still reaches
            // the selected roster's rejection of the substituted native identity.
            job.reference.native = culprit_core::JobExecutionIdentity::Mssql(
                culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(
                    culprit_mssql::agent_jobs::recorded::AgentActiveIdentity {
                        job_id: "orders".into(),
                        agent_session_id: "1".into(),
                        started_without_offset: "2020-01-01T10:00:00".into(),
                    },
                ),
            );
            job.status = culprit_model::JobExecutionStatus::InProgress;
            event.at.clone_from(&job.reference.acquisition.observed_from);
            event.until = Some(job.reference.acquisition.observed_until.clone());
            event.id = format!("job-execution:{}:{}", job.reference.key()?, event.at);
        }
        input.validate_diagnosis(&output, &self.analyzer())?;
        Ok(output.into())
    }
}

#[tokio::test]
async fn scoped_worker_rejects_a_foreign_analyzer_reply_before_reserving_output() {
    use crate::capture_fixtures::job_executions::JobExecutionCase;
    use crate::capture_fixtures::job_executions::job_execution_evidence;
    for foreign in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temp);
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
        let automatic = AutomaticSynthesis::new_in(
            Arc::new(JobChangeAnalysis { foreign }),
            CompletedCaptureBudget::default(),
            roster.clone(),
        )
        .unwrap();
        install(&mut outbox, &automatic).await;
        let (source, rows) = job_execution_evidence(JobExecutionCase::TimescaleFailed);
        let manifest = captured_fixture(&mut outbox, source, rows).await;
        let expected = original(&root, &manifest);
        match turn(&outbox, &automatic).await {
            SynthesisTurn::Failed { primary, code, .. } if foreign => {
                assert_eq!(primary, expected);
                assert_eq!(code, roster.require(&engine_ids::MSSQL).unwrap_err().code);
                assert_eq!(counts(&outbox).await, (0, 1, 0, 0));
                assert_eq!(outbox.status(20, None).await.unwrap().entries.len(), 1);
            }
            SynthesisTurn::Committed { primary, output, queue_retired: true, lost: None, .. } if !foreign => {
                assert_eq!(primary, expected);
                assert_eq!(counts(&outbox).await, (0, 1, 1, 0));
                assert_eq!(
                    outbox.verify(&output.capture.observation_id).await.unwrap().status,
                    CollectionStatus::Complete
                );
            }
            turn => panic!("expected a scoped reply decision for foreign={foreign}: {turn:?}"),
        }
    }
}

/// Says who waited, and names the server's engine or another one.
struct AffectedSession {
    engine: culprit_model::EngineId,
}

impl Synthesizer for AffectedSession {
    fn analyzer(&self) -> ComponentVersion {
        QueueAnalysis { seen: Arc::default(), cancel: None }.analyzer()
    }

    fn rules_version(&self) -> &str {
        "queue-controlled-1"
    }

    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let mut output = QueueAnalysis { seen: Arc::default(), cancel: None }.synthesize(input)?.diagnosis;
        let primary = input.primary();
        let SourceObservation::Diagnostics(_) = &primary.source().observation else {
            return Ok(output.into());
        };
        let [activity] = input.context() else { panic!("expected the authenticated activity original") };
        let TelemetryRecord::Activity(observation) = &activity.records()[0].record else { panic!("activity") };
        let mut case = Case::default();
        case.add(affected(observation, activity.reference(0)?))?;
        let case = case.judge(culprit_checks::case::who::LOCK_HOLDER);
        let case = DerivedCase::new(case.verdict, Vec::new(), case.participants);
        let TelemetryRecord::Operational(row) = &primary.records()[0].record else { panic!("revision") };
        let culprit_core::ObservationBody::DiagnosticRevision(revision) = &row.body else { panic!("revision") };
        let reference = primary.reference(0)?;
        let entry = culprit_checks::views::incident_history::explain(
            &[culprit_checks::views::incident_history::HistoryRevision { revision, original: Some(&reference) }],
            culprit_protocol::reports::incident_history_report::IncidentHistoryProvenance::AuthenticatedCapture,
            true,
        )?
        .entries
        .remove(0);
        let messages = culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages::for_entry(
            &entry,
            None,
            None,
            culprit_model::message!("view.synthesis.verify"),
        );
        let description = &mut output.description;
        description.counts.incidents = 1;
        description.output_coverage.incidents = DerivedOutputCoverage::Evaluated;
        description.analysis_id = description.expected_analysis_id()?;
        output.incidents.push(DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            engine: self.engine.clone(),
            database: IncidentDatabaseSelector::of(&primary.source().target)?,
            display: description.display.clone(),
            entry,
            original_interval: None,
            trouble: None,
            revision_reference: reference,
            victim_summary: messages.victim_summary.render(),
            earlier: None,
            case,
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
            messages,
        });
        output.validate()?;
        Ok(output.into())
    }
}

fn affected(
    observation: &culprit_core::telemetry::ActivityObservation,
    evidence: DiagnosticEvidenceRef,
) -> DerivedParticipant {
    let role = culprit_model::derived_diagnosis::DerivedParticipantRole::Affected;
    DerivedParticipant::from_activity(observation, [role], "2020-01-01T12:00:00Z", Some(false), evidence)
}

#[tokio::test]
async fn an_incident_is_saved_only_with_the_engine_that_its_evidence_was_read_from() {
    use crate::capture_fixtures::blocking::blocking_evidence_with_backend_context;
    use culprit_model::EngineRefusal;

    for (narrow, mismatched) in [(false, false), (true, false), (false, true), (true, true)] {
        let temp = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temp);
        let roster = if narrow {
            culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()
        } else {
            culprit_portable_roster::builtin_roster()
        };
        let budget = CompletedCaptureBudget::default();
        let engine = if mismatched { engine_ids::MYSQL } else { engine_ids::POSTGRES };
        let worker =
            AutomaticSynthesis::new_in(Arc::new(AffectedSession { engine }), budget, Arc::new(roster)).unwrap();
        install(&mut outbox, &worker).await;

        let (mut source, mut rows) = blocking_evidence_with_backend_context();
        let mut snapshot = source.observation.activity().unwrap().clone();
        snapshot.native_rows = 1;
        snapshot.observations = 1;
        snapshot.population = ActivityPopulation::ClientBackends;
        source.source = "pg_stat_activity".into();
        snapshot.coverage = StateSourceCoverage::collected(source.source.clone(), 1);
        source.observation = SourceObservation::plain_activity(snapshot);
        rows.truncate(1);
        let TelemetryRecord::Activity(observation) = &mut rows[0] else { panic!("activity") };
        observation.wait = None;
        observation.waiting_on_lock = Some(false);
        observation.elapsed_ms = Some(culprit_model::Counter::new(420_000));
        observation.client = Some(culprit_model::plan::ActivityClient {
            application: Some("nightly-import".into()),
            user: Some("orders_job".into()),
            host: Some("worker-7".into()),
        });
        let native = captured_fixture(&mut outbox, source, rows).await;
        let native_ref = original(&root, &native);
        assert!(matches!(turn(&outbox, &worker).await, SynthesisTurn::Committed { .. }));

        let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        let [row] = input.rows.as_slice() else { panic!("expected one native input row") };
        let TelemetryRecord::Activity(observation) = &row.row.record else { panic!("activity") };
        let expected = affected(observation, row.reference.clone());
        assert_eq!(row.reference.capture_ref(), native_ref);
        let at = "2020-01-01T12:00:03Z";
        let earlier = a_second_earlier(&input.source, &input.parent);
        let observed = observe_diagnostic_activity(
            &input.source,
            &input.parent,
            &[DiagnosticActivityRow { reference: &row.reference, observation }],
            input.checkpoint.as_ref().or(Some(&earlier)),
            &ActivityPolicy::default(),
            at,
        )
        .unwrap();
        assert_eq!(observed.revisions.len(), 1);
        let diagnostic = outbox
            .commit_diagnostics(
                input,
                DiagnosticUpdate {
                    step_id: digest(b"recorded orders activity"),
                    analyzed_at: culprit_model::UtcInstant::parse(at).unwrap(),
                    revisions: observed.revisions,
                    historical_episodes: vec![],
                    checkpoint: observed.checkpoint,
                },
            )
            .await
            .unwrap();

        let state = turn(&outbox, &worker).await;
        if mismatched {
            let SynthesisTurn::Failed { primary, code, .. } = state else {
                panic!("expected a refusal of the other engine: {state:?}")
            };
            assert_eq!(primary.capture, diagnostic);
            assert_eq!(code, culprit_model::Error::from(EngineRefusal::InvalidSource).code);
            assert_eq!(counts(&outbox).await, (0, 2, 1, 0));
            assert_eq!(outbox.status(20, None).await.unwrap().captures, 3);
        } else {
            let SynthesisTurn::Committed { primary, output, queue_retired: true, .. } = state else {
                panic!("expected a committed incident: {state:?}")
            };
            assert_eq!(primary.capture, diagnostic);
            assert_eq!(counts(&outbox).await, (0, 2, 2, 0));
            let manifest = outbox.verify(&output.capture.observation_id).await.unwrap();
            assert_eq!(manifest.status, CollectionStatus::Complete);
            assert_eq!(original(&root, &manifest), output);
            let file = manifest.files.iter().find(|file| file.stream == TelemetryStream::DerivedIncidents).unwrap();
            assert_eq!(file.rows, 1);
            let body = fs::read_to_string(root.join("captures").join(&output.capture.observation_id).join(&file.file))
                .unwrap();
            let row: ExportedRecord = serde_json::from_str(&body).unwrap();
            let TelemetryRecord::DerivedIncident(incident) = row.record else { panic!("expected the sealed incident") };
            let [saved] = incident.case.participants.entries.as_slice() else { panic!("one session") };
            assert_eq!((&saved.actor, &saved.sightings), (&expected.actor, &expected.sightings));
            assert_eq!((&saved.client, &saved.statements), (&expected.client, &expected.statements));
        }
    }
}

#[tokio::test]
async fn automatic_jobs_pin_committed_originals_survive_restart_and_never_enroll_their_own_output() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let automatic = automatic(seen.clone(), None);
    install(&mut outbox, &automatic).await;
    let manifest = complete(&mut outbox).await;
    let primary = original(&root, &manifest);
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    let health = backlog(&outbox).await;
    assert_eq!((health.pending, health.failed), (1, 0));
    assert_eq!(health.oldest_pending.unwrap().primary, primary);
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    assert!(
        outbox.reserve("fixture", &request()).await.is_err(),
        "a persisted host policy cannot run with no installed callback"
    );
    install(&mut outbox, &automatic).await;
    let SynthesisTurn::Committed { primary: actual, output, queue_retired, .. } = turn(&outbox, &automatic).await
    else {
        panic!()
    };
    assert_eq!(actual, primary);
    assert!(queue_retired);
    let sealed = outbox.verify(&output.capture.observation_id).await.unwrap();
    assert_eq!(sealed.source_queries, 0);
    assert_eq!(sealed.request.collection(), TelemetryCollection::DerivedDiagnosis);
    assert_eq!(sealed.status, CollectionStatus::Complete);
    assert_eq!(counts(&outbox).await, (0, 1, 1, 0));
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Idle));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].primary, primary);
    assert!(seen[0].context.is_empty());
    assert!(seen[0].primary_rows > 0);
    assert!(seen[0].issues.contains(&SynthesisContextIssue::CatalogNotRetainedAsOf));
}

#[tokio::test]
async fn automatic_work_defers_for_every_live_native_lease_phase_and_never_recovers_that_owner() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let automatic = automatic(seen.clone(), None);
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let mut live = outbox.reserve("fixture", &request()).await.unwrap();
    let identity = live.identity().clone();
    for phase in 0..3 {
        if phase == 1 {
            live.source_started().await.unwrap();
        }
        if phase == 2 {
            live.source_closed(SourceShutdown::Quiescent).await.unwrap();
        }
        let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
        assert!(matches!(
            delivery.synthesize_pending(&automatic, operation.handle(), ()).await.unwrap(),
            SynthesisTurn::Deferred { reason: SynthesisDeferral::NativeCaptureOwned }
        ));
        let status = delivery.status(20, None).await.unwrap();
        let retained = status.entries.iter().find(|entry| entry.capture == identity).unwrap();
        assert_eq!(retained.state, OutboxCaptureState::Capturing);
        assert_eq!(
            retained.source_work,
            [SourceWorkState::NotStarted, SourceWorkState::Active, SourceWorkState::Quiescent][phase]
        );
    }
    assert!(seen.lock().unwrap().is_empty());
    // Existing native fixture owner seals and finishes; the automatic worker never takes its client.
    let mut files = crate::collector::record_verification::create(live.directory(), request(), identity, None).unwrap();
    files.describe(source()).unwrap();
    for (index, stream) in TelemetryCollection::QueryHistory.streams().iter().enumerate() {
        files.write_stream(index, &records(*stream)).unwrap();
    }
    files.confirm_source(SourceCompletion::Verified).unwrap();
    files.finish(0).unwrap();
    live.finish().await.unwrap();
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { .. }));
}

#[tokio::test]
async fn cancellation_before_work_and_during_analysis_keeps_the_pending_original_and_frozen_plan() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let cancellation =
        Arc::new(Mutex::new(Some(OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap())));
    let automatic = automatic(seen.clone(), Some(cancellation.clone()));
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    let before = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let handle = before.handle();
    drop(before);
    assert!(outbox.delivery().synthesize_pending(&automatic, handle, ()).await.is_err());
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    let handle = cancellation.lock().unwrap().as_ref().unwrap().handle();
    assert!(outbox.delivery().synthesize_pending(&automatic, handle, ()).await.is_err());
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    let plan: String = outbox
        .files
        .run(|| {
            |files| {
                Ok(files
                    .journal
                    .test_conn()
                    .query_row("SELECT plan_json FROM synthesis_jobs", [], |row| row.get(0))
                    .unwrap())
            }
        })
        .await
        .unwrap();
    assert!(!plan.is_empty());
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { .. }));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn registration_is_before_sources_and_input_backpressure_preserves_a_real_output_slot() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut late) = box_at(&temp);
    complete(&mut late).await;
    let observer = automatic(Arc::new(Mutex::new(vec![])), None);
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    assert!(late.register_automatic_synthesis(&observer, operation.handle(), ()).await.is_err());
    let temp = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &temp.path().join("bounded"),
        OutboxLimits { max_captures: 3, ..Default::default() },
    )
    .unwrap();
    install(&mut outbox, &observer).await;
    complete(&mut outbox).await;
    complete(&mut outbox).await;
    assert_eq!(kind(&outbox.reserve("fixture", &request()).await.err().unwrap()), OutboxProblem::CapturesFull);
    assert_eq!(counts(&outbox).await, (2, 0, 0, 2));
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 3);
}

#[tokio::test]
async fn empty_native_and_diagnostic_captures_are_both_enrolled_without_fabricated_row_references() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let automatic = automatic(seen.clone(), None);
    install(&mut outbox, &automatic).await;
    super::super::eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", None).await;
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let diagnostic = outbox
        .commit_diagnostics(
            input.clone(),
            super::super::restored_diagnostics::pending_update(&input, "automatic-empty"),
        )
        .await
        .unwrap();
    assert_eq!(counts(&outbox).await.0, 2);
    for _ in 0..2 {
        assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { .. }));
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().any(|seen| seen.primary.capture == diagnostic));
    assert!(seen.iter().all(|seen| seen.primary_rows == 0));
    assert!(seen.iter().all(|seen| seen.context.is_empty()));
}

#[tokio::test]
async fn archival_releases_derived_pins_and_retires_completed_queue_and_output_metadata_with_the_primary() {
    use crate::collector::delivery::recovery::stage_and_commit;
    let temp = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::super::eviction::remote_box(temp.path()).await;
    let observer = automatic(Arc::new(Mutex::new(vec![])), None);
    install(&mut outbox, &observer).await;
    let primary = complete(&mut outbox).await;
    let SynthesisTurn::Committed { output, .. } = turn(&outbox, &observer).await else { panic!() };
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(&primary.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let native = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    assert!(!delivery.evict(&native).await.unwrap());
    let prepared = delivery.prepare(&output.capture.observation_id, contract, vec![]).await.unwrap();
    let derived = stage_and_commit(&store, &owner, Some(&native.manifest().range_id), &prepared).await.unwrap();
    delivery.mark_archived(&derived).await.unwrap();
    // The newest history stays for captures that name statements without their texts. The next one takes its place.
    assert!(!delivery.evict(&native).await.unwrap());
    complete(&mut outbox).await;
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    assert!(outbox.delivery().evict(&native).await.unwrap());
    assert_eq!(counts(&outbox).await, (0, 1, 1, 0), "only the next history is left");
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Idle));
    assert!(store.load(&derived.manifest().range_id).await.is_ok());
}

async fn captured_fixture(
    outbox: &mut Outbox,
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
) -> CollectionManifest {
    let collection = source.observation.collection();
    let selection = match collection {
        TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(dataset),
        TelemetryCollection::QueryHistory => CollectionSelection::QueryHistory {
            from: source.query_history().unwrap().interval.from.clone(),
            until: source.query_history().unwrap().interval.until.clone(),
        },
        TelemetryCollection::DeadlockHistory => {
            let read = source.observation.events().unwrap();
            CollectionSelection::DeadlockHistory { from: read.from.clone(), until: read.until.clone(), after: None }
        }
        TelemetryCollection::Activity => CollectionSelection::plain_activity(),
        _ => panic!("this fixture uses existing catalog/history/activity readers only"),
    };
    let subject = match &source.target {
        CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
        _ => CollectionSubject::Database,
    };
    let request = CollectionRequest { subject, selection, budget: CollectionBudget::default() };
    let mut lease = outbox.reserve("fixture", &request).await.unwrap();
    let mut files =
        crate::collector::record_verification::create(lease.directory(), request, lease.identity().clone(), None)
            .unwrap();
    lease.source_started().await.unwrap();
    files.describe(source).unwrap();
    for (index, stream) in collection.streams().iter().enumerate() {
        files
            .write_stream(index, &rows.iter().filter(|row| row.stream() == *stream).cloned().collect::<Vec<_>>())
            .unwrap();
    }
    files.confirm_source(SourceCompletion::Verified).unwrap();
    lease.source_closed(SourceShutdown::Quiescent).await.unwrap();
    let manifest = files.finish(0).unwrap();
    lease.finish().await.unwrap();
    manifest
}
fn history_rows(source: &CollectionDescription) -> Vec<TelemetryRecord> {
    let identity = plan();
    let query_id = identity.query.definition_id(source).unwrap();
    let plan_id = identity.definition_id(source).unwrap();
    let mut rows =
        TelemetryCollection::QueryHistory.streams().iter().flat_map(|stream| records(*stream)).collect::<Vec<_>>();
    for row in &mut rows {
        match row {
            TelemetryRecord::QueryRuntime(point) => {
                point.key.references.query.as_mut().unwrap().definition_id = Some(query_id.clone());
                point.key.references.plan.as_mut().unwrap().definition_id = Some(plan_id.clone());
            }
            TelemetryRecord::QueryDefinition(definition) => definition.id = query_id.clone(),
            TelemetryRecord::PlanDefinition(definition) => {
                definition.id = plan_id.clone();
                definition.query_definition_id = Some(query_id.clone());
            }
            _ => (),
        }
    }
    rows
}

fn catalog_with_native_incarnation(
    case: crate::capture_fixtures::table_temporal::TableTemporalCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = crate::capture_fixtures::table_temporal::table_temporal_evidence(case);
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = Some("recorded-native-catalog-generation".into());
    (source, rows)
}

#[tokio::test]
async fn selected_catalog_context_keeps_exact_incarnation_partial_coverage_and_its_own_acquisition_clock() {
    use crate::capture_fixtures::table_temporal::TableTemporalCase;
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let (catalog_source, rows) = catalog_with_native_incarnation(TableTemporalCase::Partial);
    let catalog = captured_fixture(&mut outbox, catalog_source.clone(), rows).await;
    let mut history = source();
    history.target = catalog_source.target;
    let native = captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await;
    for _ in 0..2 {
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }
    let seen = seen.lock().unwrap();
    let result = seen.iter().find(|seen| seen.primary.capture == native.capture).unwrap();
    assert_eq!(result.context, vec![original(&root, &catalog)]);
    assert!(!result.issues.contains(&SynthesisContextIssue::CatalogNotRetainedAsOf));
    assert_eq!(
        catalog.description.unwrap().observation.snapshot().unwrap().sources[0].state,
        culprit_model::SourceState::Partial
    );
    assert!(
        chrono::DateTime::parse_from_rfc3339(catalog.finished_at.as_ref().unwrap()).unwrap()
            <= chrono::DateTime::parse_from_rfc3339(&native.started_at).unwrap()
    );
}

/// Before, one catalog over the allowance ended every analysis of its database.
#[tokio::test]
async fn a_catalog_over_the_allowance_is_named_and_left_out_and_the_smaller_ones_are_still_read() {
    use crate::capture_fixtures::{
        index_configuration::{IndexConfigurationCase, index_configuration_evidence},
        table_temporal::TableTemporalCase,
    };
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let ample = automatic(seen.clone(), None);
    install(&mut outbox, &ample).await;
    let (source_of_tables, rows) = catalog_with_native_incarnation(TableTemporalCase::Partial);
    let mut captured = vec![captured_fixture(&mut outbox, source_of_tables.clone(), rows).await];
    // The older version of the indexes would fit, but the newer one has replaced it.
    for case in [IndexConfigurationCase::Mixed, IndexConfigurationCase::Partial] {
        let (mut indexes, rows) = index_configuration_evidence(case);
        indexes.target = source_of_tables.target.clone();
        captured.push(captured_fixture(&mut outbox, indexes, rows).await);
    }
    for _ in 0..3 {
        assert!(matches!(turn(&outbox, &ample).await, SynthesisTurn::Committed { .. }));
    }
    let mut history = source();
    history.target = source_of_tables.target;
    captured.push(captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await);
    let [tables, older, newer, history] = captured.as_slice() else { unreachable!() };

    let ids = captured.iter().map(|manifest| manifest.capture.observation_id.clone()).collect::<Vec<_>>();
    let sizes = outbox
        .files
        .run(|| {
            move |files| ids.iter().map(|id| Ok(files.journal.capture(id)?.charged_bytes)).collect::<Result<Vec<_>>>()
        })
        .await
        .unwrap();
    let max_bytes = sizes[3] + sizes[0].max(sizes[1]);
    let owner = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let operation = owner.handle();
    let cancel = Some(Arc::new(Mutex::new(Some(owner))));
    let tight = AutomaticSynthesis::new(
        Arc::new(QueueAnalysis { seen: seen.clone(), cancel }),
        CompletedCaptureBudget { max_bytes, ..Default::default() },
    )
    .unwrap();
    // The first attempt stops after its choice was saved. The second has room for everything and keeps that choice.
    assert!(outbox.delivery().synthesize_pending(&tight, operation, ()).await.is_err());
    let SynthesisTurn::Committed { primary, .. } = turn(&outbox, &ample).await else { panic!() };
    assert_eq!(primary, original(&root, history));
    let seen = seen.lock().unwrap();
    let attempts = seen.iter().filter(|seen| seen.primary == primary).collect::<Vec<_>>();
    assert_eq!(attempts.len(), 2);
    for attempt in attempts {
        assert_eq!(attempt.context, [original(&root, tables)]);
        let left_out = [newer, older].map(|manifest| original(&root, manifest));
        let no_room = Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::NoRoom));
        assert_eq!(attempt.refused, left_out.clone().map(|capture| (capture, no_room, false)));
        assert_eq!(attempt.issues, left_out.map(|capture| SynthesisContextIssue::NoRoom { capture }));
    }
}

#[tokio::test]
async fn an_analysis_and_the_status_name_a_catalog_that_the_queue_had_no_room_for_until_the_next_one_is_saved() {
    use crate::capture_fixtures::{
        index_configuration::{IndexConfigurationCase, index_configuration_evidence},
        table_temporal::TableTemporalCase,
    };
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let (tables, rows) = catalog_with_native_incarnation(TableTemporalCase::Partial);
    let mut history = source();
    history.target = tables.target.clone();
    captured_fixture(&mut outbox, tables.clone(), rows.clone()).await;
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    // A third of the queue in one entry is more than all entries together may hold.
    let grow =
        "UPDATE synthesis_context_heads SET bytes=(SELECT json_extract(limits_json,'$.max_bytes')/3 FROM metadata)";
    let grown = outbox.files.run(|| move |files| Ok(files.journal.test_conn().execute(grow, []).unwrap())).await;
    assert_eq!(grown.unwrap(), 1);
    let (mut indexes, index_rows) = index_configuration_evidence(IndexConfigurationCase::Mixed);
    indexes.target = tables.target.clone();
    let indexes = captured_fixture(&mut outbox, indexes, index_rows).await;
    let without = captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await;
    assert_eq!(outbox.status(1, None).await.unwrap().dropped_context, [("fixture".to_owned(), 1)].into());
    for _ in 0..2 {
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }
    let again = captured_fixture(&mut outbox, tables, rows).await;
    let with = captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await;
    assert!(outbox.status(1, None).await.unwrap().dropped_context.is_empty());
    for _ in 0..2 {
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }

    let seen = seen.lock().unwrap();
    let analysis = |manifest: &CollectionManifest| {
        let found = seen.iter().find(|seen| seen.primary.capture == manifest.capture).unwrap();
        (found.context.clone(), found.issues.clone())
    };
    let (context, issues) = analysis(&without);
    assert_eq!(context, [original(&root, &indexes)]);
    assert_eq!(issues, [SynthesisContextIssue::CatalogDropped]);
    assert_eq!(issues[0].derived_issue(), culprit_model::derived_diagnosis::DerivedContextIssue::CatalogDropped);
    let (context, issues) = analysis(&with);
    assert_eq!(context, [original(&root, &again), original(&root, &indexes)]);
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn compile_counters_are_analyzed_beside_the_newest_query_history_of_their_database_and_say_when_it_had_to_go() {
    use crate::capture_fixtures::compilation_definitions::compilation_definition_evidence_cases;
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let case = |name| compilation_definition_evidence_cases().into_iter().find(|case| case.name == name).unwrap();
    let (texts, text_rows) = case("matched").definitions.unwrap();
    let (other_texts, other_rows) = case("changed_namespace").definitions.unwrap();
    let (counters, counter_rows) = case("matched").current;
    let own_server = case("own_server");
    let (own_texts, own_text_rows) = own_server.definitions.unwrap();
    let own_history = captured_fixture(&mut outbox, own_texts, own_text_rows).await;
    let own_counted = captured_fixture(&mut outbox, own_server.current.0, own_server.current.1).await;

    let older = captured_fixture(&mut outbox, texts.clone(), text_rows.clone()).await;
    let newest = captured_fixture(&mut outbox, texts, text_rows).await;
    let other = captured_fixture(&mut outbox, other_texts.clone(), other_rows.clone()).await;
    let counted = captured_fixture(&mut outbox, counters.clone(), counter_rows.clone()).await;
    for _ in 0..6 {
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }
    // The queue needs the room, and the history leaves for the next one of another database.
    let grow =
        "UPDATE synthesis_context_heads SET bytes=(SELECT json_extract(limits_json,'$.max_bytes')/3 FROM metadata)";
    outbox.files.run(|| move |files| Ok(files.journal.test_conn().execute(grow, []).unwrap())).await.unwrap();
    captured_fixture(&mut outbox, other_texts, other_rows).await;
    let counted_again = captured_fixture(&mut outbox, counters, counter_rows).await;
    for _ in 0..2 {
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }

    let seen = seen.lock().unwrap();
    let analysis = |manifest: &CollectionManifest| {
        let found = seen.iter().find(|seen| seen.primary.capture == manifest.capture).unwrap();
        (found.context.clone(), found.issues.clone())
    };
    let no_catalog = vec![SynthesisContextIssue::CatalogNotRetainedAsOf];
    assert_eq!(analysis(&counted), (vec![original(&root, &newest)], no_catalog.clone()));
    // The counters name the server that answered, and the history only the database.
    assert_eq!(analysis(&own_counted).0, [original(&root, &own_history)]);
    for history in [&older, &newest, &other] {
        assert_eq!(analysis(history), (vec![], no_catalog.clone()), "no other analysis reads these texts");
    }
    assert_eq!(analysis(&counted_again), (vec![], vec![SynthesisContextIssue::CatalogDropped]));
}

/// Most files are fast enough, and then nobody has to open a history.
#[tokio::test]
async fn only_slow_files_are_analyzed_beside_a_query_history() {
    use crate::capture_fixtures::slow_files::{slow_file, who_read};
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let [fast, slow] = [19, 20].map(|average| slow_file(average, Some("2020-01-01T05:00:00Z")));
    let (history, statements) = who_read(&slow.0.target, 6);
    let history = captured_fixture(&mut outbox, history, statements).await;
    let fast = captured_fixture(&mut outbox, fast.0, fast.1).await;
    let slow = captured_fixture(&mut outbox, slow.0, slow.1).await;
    for _ in 0..3 {
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }
    let seen = seen.lock().unwrap();
    let context = |manifest: &CollectionManifest| {
        let analyzed = seen.iter().find(|seen| seen.primary.capture == manifest.capture);
        analyzed.unwrap().context.clone()
    };
    assert_eq!(context(&slow), [original(&root, &history)]);
    assert_eq!(context(&fast), []);
}

#[tokio::test]
async fn newer_catalogs_and_changed_native_database_generations_are_not_substituted_for_missing_context() {
    use crate::capture_fixtures::table_temporal::TableTemporalCase;
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let (catalog_source, rows) = catalog_with_native_incarnation(TableTemporalCase::SystemVersioned);
    let mut history = source();
    history.target = catalog_source.target.clone();
    let first = captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await;
    let catalog = captured_fixture(&mut outbox, catalog_source.clone(), rows).await;
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    assert!(
        seen.lock().unwrap().iter().find(|seen| seen.primary.capture == first.capture).unwrap().context.is_empty(),
        "future acquisition is not historical context"
    );
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    let matching = captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await;
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .find(|seen| seen.primary.capture == matching.capture)
            .unwrap()
            .context
            .iter()
            .any(|reference| reference.capture == catalog.capture),
        "the same source and generation must actually have usable earlier catalog context"
    );
    let CollectionTarget::Database(database) = &mut history.target else { panic!() };
    database.incarnation = Some("different-native-database-generation".into());
    let changed = captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await;
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    assert!(
        seen.lock().unwrap().iter().find(|seen| seen.primary.capture == changed.capture).unwrap().context.is_empty(),
        "same route label cannot repair a native incarnation mismatch"
    );
}

#[tokio::test]
async fn late_canonical_corruption_never_reaches_analysis_or_installs_a_successful_queue_result() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let primary = complete(&mut outbox).await;
    damage(&root, &primary);
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Failed { .. }));
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(counts(&outbox).await, (0, 1, 0, 0));
    let health = backlog(&outbox).await;
    assert_eq!((health.pending, health.failed), (0, 1));
    assert!(health.oldest_pending.is_none());
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Idle));
    assert_eq!(backlog(&outbox).await.failed, 1, "no pending work is not a healthy failed attempt");
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!(status.source_debts, 0);
    assert!(status.entries.iter().all(|entry| entry.state != OutboxCaptureState::Ready));
}

#[tokio::test]
async fn a_failed_queue_acknowledgement_returns_the_known_commit_and_restart_reuses_that_exact_output() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen, None);
    install(&mut outbox, &observer).await;
    complete(&mut outbox).await;
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_synthesis_ack BEFORE DELETE ON synthesis_jobs BEGIN SELECT RAISE(ABORT,'controlled'); END",
    )
    .await;
    let SynthesisTurn::Committed { output, queue_retired, .. } = turn(&outbox, &observer).await else { panic!() };
    assert!(!queue_retired);
    assert_eq!(counts(&outbox).await, (1, 0, 1, 1));
    journal_fault(&outbox, "DROP TRIGGER fail_synthesis_ack").await;
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    install(&mut outbox, &observer).await;
    let SynthesisTurn::Committed { output: replayed, queue_retired, .. } = turn(&outbox, &observer).await else {
        panic!()
    };
    assert!(queue_retired);
    assert_eq!(replayed, output);
    assert_eq!(counts(&outbox).await, (0, 1, 1, 0));
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
}

#[tokio::test]
async fn a_real_pending_diagnostic_follows_exact_native_ancestry_and_missing_archived_context_remains_explicit() {
    use crate::collector::delivery::recovery::stage_and_commit;
    let temp = tempfile::tempdir().unwrap();
    let (store, owner, contract, mut outbox) = super::super::eviction::remote_box(temp.path()).await;
    let root = temp.path().join("outbox");
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let actor:ActivityObservation=serde_json::from_value(serde_json::json!({"key":{"session":{"id":"61","generation":"2020-01-01T07:00:00.1533333"},"request":{"id":"0","generation":"request-1"}},"blocking_status":"known","idle":false,"scope":"request-database","state":"running","open_transactions":0,"elapsed_ms":"420000","session_counters":{},"request_counters":{},"statement":{"state":"unavailable","reason":"not-collected"}})).unwrap();
    super::super::restored_diagnostics::earlier_poll(&mut outbox, actor.clone(), SourcePartition::Target).await;
    assert!(turns(&outbox, &observer).await > 0);
    let primary = super::super::eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", Some(actor)).await;
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let native_original = input.parent.clone();
    let diagnostic = outbox
        .commit_diagnostics(
            input.clone(),
            super::super::restored_diagnostics::pending_update(&input, "automatic-ancestry"),
        )
        .await
        .unwrap();
    // Canonical selection uses the same closed Core reference walker that automatic synthesis consumes.
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let diagnostic_manifest = outbox.verify(&diagnostic.observation_id).await.unwrap();
    let diagnostic_ref = original(&root, &diagnostic_manifest);
    let expected = native_original.clone();
    outbox
        .delivery()
        .with_synthesis_inputs(selected(diagnostic_ref.clone(), vec![]), operation.handle(), (), move |capture| {
            let revision = capture
                .primary()
                .records()
                .iter()
                .find_map(|row| match &row.record {
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                        ..
                    }) => Some(revision),
                    _ => None,
                })
                .unwrap();
            assert!(revision.referenced_evidence()?.iter().any(|link| match link.target {
                culprit_protocol::DiagnosticAncestryTarget::Record(row) => row.capture_ref() == expected,
                culprit_protocol::DiagnosticAncestryTarget::Capture(capture) => *capture == expected,
            }));
            Ok(())
        })
        .await
        .unwrap();
    let SynthesisTurn::Committed { output, .. } = turn(&outbox, &observer).await else { panic!() };
    let delivery = outbox.delivery();
    let prepared = delivery.prepare(&primary.capture.observation_id, contract.clone(), vec![]).await.unwrap();
    let native = stage_and_commit(&store, &owner, None, &prepared).await.unwrap();
    let prepared = delivery.prepare(&diagnostic.observation_id, contract.clone(), vec![]).await.unwrap();
    let diagnostic_commit =
        stage_and_commit(&store, &owner, Some(&native.manifest().range_id), &prepared).await.unwrap();
    delivery.mark_archived(&diagnostic_commit).await.unwrap();
    let prepared = delivery.prepare(&output.capture.observation_id, contract, vec![]).await.unwrap();
    let output_commit =
        stage_and_commit(&store, &owner, Some(&diagnostic_commit.manifest().range_id), &prepared).await.unwrap();
    delivery.mark_archived(&output_commit).await.unwrap();
    outbox.needs_room().await;
    assert!(!delivery.evict(&native).await.unwrap(), "the diagnosis still waits for its analysis");
    // A queue that was restored from the archive can have the diagnosis without its original.
    let release =
        |files: &mut Files| files.journal.test_conn().execute("DELETE FROM diagnostic_pins", []).map_err(|_| storage());
    outbox.files.run(|| release).await.unwrap();
    assert!(delivery.evict(&native).await.unwrap());
    let SynthesisTurn::Committed { primary, .. } = turn(&outbox, &observer).await else { panic!() };
    assert_eq!(primary, diagnostic_ref);
    let seen = seen.lock().unwrap();
    let answer = seen.iter().find(|entry| entry.primary == diagnostic_ref).unwrap();
    assert!(answer.context.is_empty());
    assert!(answer.issues.contains(&SynthesisContextIssue::MissingLocalOriginal { capture: native_original }));
    assert_eq!(answer.primary_rows, 1);
}

#[tokio::test]
async fn automatic_diagnostic_context_is_the_exact_authenticated_original_with_its_recorded_session_generation() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let actor:ActivityObservation=serde_json::from_value(serde_json::json!({"key":{"session":{"id":"61","generation":"2020-01-01T07:00:00.1533333"},"request":{"id":"0","generation":"request-1"}},"blocking_status":"known","idle":false,"scope":"request-database","state":"running","open_transactions":0,"elapsed_ms":"420000","session_counters":{},"request_counters":{},"statement":{"state":"unavailable","reason":"not-collected"}})).unwrap();
    super::super::restored_diagnostics::earlier_poll(&mut outbox, actor.clone(), SourcePartition::Target).await;
    let native = super::super::eviction::activity(&mut outbox, "2020-01-01T06:00:00Z", Some(actor)).await;
    let input = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
    let diagnostic = outbox
        .commit_diagnostics(
            input.clone(),
            super::super::restored_diagnostics::pending_update(&input, "automatic-positive-ancestry"),
        )
        .await
        .unwrap();
    turns(&outbox, &observer).await;
    let seen = seen.lock().unwrap();
    let diagnostic = seen.iter().find(|entry| entry.primary.capture == diagnostic).unwrap();
    assert_eq!(diagnostic.context, vec![original(&root, &native)]);
    assert!(!diagnostic.issues.iter().any(|issue| matches!(
        issue,
        SynthesisContextIssue::MissingLocalOriginal { .. } | SynthesisContextIssue::UnavailableOriginal { .. }
    )));
}

struct HeldAnalysis {
    ordinary: QueueAnalysis,
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}
impl Synthesizer for HeldAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        self.ordinary.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.ordinary.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        self.entered.lock().unwrap().take().unwrap().send(()).unwrap();
        let (mutex, ready) = self.release.as_ref();
        let mut released = mutex.lock().unwrap();
        while !*released {
            released = ready.wait(released).unwrap();
        }
        self.ordinary.synthesize(input)
    }
}
struct WorkerGuard(Option<tokio::sync::oneshot::Sender<()>>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}
#[tokio::test]
async fn dropping_the_async_queue_caller_retains_files_and_the_external_guard_until_the_started_worker_stops() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let (entered, started) = tokio::sync::oneshot::channel();
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let observer = Arc::new(
        AutomaticSynthesis::new(
            Arc::new(HeldAnalysis {
                ordinary: QueueAnalysis { seen: Arc::new(Mutex::new(vec![])), cancel: None },
                entered: Mutex::new(Some(entered)),
                release: release.clone(),
            }),
            CompletedCaptureBudget::default(),
        )
        .unwrap(),
    );
    install(&mut outbox, &observer).await;
    complete(&mut outbox).await;
    let delivery = outbox.delivery();
    let automatic = observer.clone();
    let (closed, mut settled) = tokio::sync::oneshot::channel();
    let caller = tokio::spawn(async move {
        let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
        delivery.synthesize_pending(&automatic, operation.handle(), WorkerGuard(Some(closed))).await
    });
    started.await.unwrap();
    caller.abort();
    let _ = caller.await;
    assert!(
        matches!(settled.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
        "the actual blocking worker still owns the guard"
    );
    {
        let (mutex, ready) = release.as_ref();
        *mutex.lock().unwrap() = true;
        ready.notify_one();
    }
    settled.await.unwrap();
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
}

#[tokio::test]
async fn malformed_terminal_health_cannot_be_reported_as_an_empty_healthy_queue() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let observer = automatic(Arc::new(Mutex::new(vec![])), None);
    install(&mut outbox, &observer).await;
    complete(&mut outbox).await;
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    journal_fault(&outbox, "UPDATE synthesis_processed SET result_json='{}'").await;
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    assert!(outbox.delivery().synthesis_backlog(operation.handle(), ()).await.is_err());
}

pub(in crate::collector) mod answers;
mod broken_entries;
mod changed_rows;
mod counter_incidents;
mod failed_without_a_lock;
mod failures;
mod held_up_hour;
mod hours;
mod informational;
pub(in crate::collector) mod later_history;
mod machines;
mod no_room;
mod out_of_time;

mod points;
mod refused_context;
mod replication_series;
mod rules_versions;
mod statement_incidents;
mod unchanged;

#[tokio::test]
async fn backfill_cursor_jobs_and_pins_commit_together_in_capture_order_across_epochs() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let first = original(&root, &complete(&mut outbox).await);
    let second = original(&root, &complete(&mut outbox).await);
    drop(outbox);

    let observer = automatic(Arc::default(), None);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    install(&mut outbox, &observer).await;
    // This later epoch enrolls first. Both earlier captures still have to precede it on replay.
    let latest = original(&root, &complete(&mut outbox).await);
    assert_eq!(backlog(&outbox).await.oldest_pending.unwrap().primary, latest);
    let before = outbox.status(1, None).await.unwrap().charged_bytes;
    journal_fault(
        &outbox,
        "CREATE TRIGGER stop_backfill BEFORE UPDATE OF backfill_sequence ON synthesis_configuration
         BEGIN SELECT RAISE(ABORT,'controlled-stop'); END",
    )
    .await;
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    assert!(outbox.delivery().synthesize_pending(&observer, operation.handle(), ()).await.is_err());
    assert_eq!(counts(&outbox).await, (1, 0, 0, 1));
    assert_eq!(outbox.status(1, None).await.unwrap().charged_bytes, before);
    journal_fault(&outbox, "DROP TRIGGER stop_backfill").await;
    drop(outbox);

    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    install(&mut outbox, &observer).await;
    for (expected, remaining) in [(first, 2), (second, 1), (latest, 0)] {
        let SynthesisTurn::Committed { primary, queue_retired, .. } = turn(&outbox, &observer).await else {
            panic!("each valid original must settle before a later revision");
        };
        assert_eq!(primary, expected);
        assert!(queue_retired);
        assert_eq!(backlog(&outbox).await.pending, remaining);
    }
    assert_eq!(counts(&outbox).await, (0, 3, 3, 0));
}

/// Captures from before the analyzer get in line one page a turn, while each turn saves an analysis as well. None of those
/// gets in line itself, so there are as many turns as captures.
#[tokio::test]
async fn a_queue_of_more_than_one_page_of_old_captures_comes_to_its_end() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let originals = SYNTHESIS_BACKFILL_PAGE + 1;
    for _ in 0..originals {
        complete(&mut outbox).await;
    }
    drop(outbox);

    let observer = automatic(Arc::default(), None);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    install(&mut outbox, &observer).await;
    assert_eq!(backlog(&outbox).await.pending, 0, "the first turn puts the first page in line");
    for analysed in 1..=originals {
        let turn = turn(&outbox, &observer).await;
        assert!(matches!(turn, SynthesisTurn::Committed { queue_retired: true, .. }), "turn {analysed}: {turn:?}");
    }
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Idle));
    assert_eq!(backlog(&outbox).await.pending, 0);
    assert_eq!(counts(&outbox).await, (0, originals, originals, 0));
}

#[tokio::test]
async fn a_displaced_queue_receipt_cannot_borrow_the_identity_of_another_pending_original() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let observer = automatic(Arc::default(), None);
    install(&mut outbox, &observer).await;
    complete(&mut outbox).await;
    complete(&mut outbox).await;
    journal_fault(
        &outbox,
        "UPDATE synthesis_jobs SET primary_json=(SELECT primary_json FROM synthesis_jobs ORDER BY rowid DESC LIMIT 1)
         WHERE rowid=(SELECT min(rowid) FROM synthesis_jobs)",
    )
    .await;
    let operation = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let error = outbox.delivery().synthesis_backlog(operation.handle(), ()).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert!(outbox.delivery().synthesize_pending(&observer, operation.handle(), ()).await.is_err());
    assert_eq!(counts(&outbox).await, (2, 0, 0, 2));
}
