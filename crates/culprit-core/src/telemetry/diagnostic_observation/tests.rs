use super::{
    ActivityBlockingStatus, ActivityCondition, ActivityObservation, ActivityPolicy, CollectionDescription,
    DiagnosticActivityRow, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEpisode,
    DiagnosticObservationUpdate, DiagnosticRecoveryProof, DiagnosticSignal, ReadLacks, TelemetryRecord,
    observe_diagnostic_activity,
};
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityWait, DIAGNOSTICS_SOURCE, DiagnosticCaptureDescription, DiagnosticCheckpoint, DiagnosticFocus,
    DiagnosticPopulation, DiagnosticSourceKind, EngineConditionSource, ExportedRecord, PageWaitObservation,
    SnapshotDataset, SourceObservation, StateSnapshotDescription, analyze_diagnostic_own_answer,
};
use crate::telemetry::{ActivityWaitFocus, ActivityWaitFocusResult, DiagnosticCheckpointPart, DiagnosticOriginalRow};
use crate::telemetry::{DiagnosticRevision, ObservationReferences};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, NativeActivityIdentity, NativeIdentity,
    SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{
    EngineId, MeasurementScope,
    identity::DatabaseIdentity,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql::dataset::IncidentFamily;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState, PageWaitResolution};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::DiagnosticLifecycle;
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, activity::ActivityCounters};
use culprit_protocol::{DiagnosticEvidenceRef, SourcePartition, TelemetryRange};

mod blocking_statements;
mod canonical_positions;
#[cfg(feature = "test-support")]
mod channels;
mod client_waits;
mod compiler_admission;
mod current_request_work;
mod further_questions;
mod hidden_start;
mod investigations;
mod limits;
mod log_rate;
mod long_runs;
mod one_target;
mod page_read_once;
mod page_waiters;
mod page_writers;
mod partitions;
mod planning;
mod request_memory;
mod session_authority;
mod waits;
mod worker_queue;

fn operational_records(rows: &[(DiagnosticEvidenceRef, crate::Observation)]) -> Vec<TelemetryRecord> {
    rows.iter().map(|(_, observation)| TelemetryRecord::Operational(observation.clone())).collect()
}

fn original_rows<'a, T>(
    rows: &'a [(DiagnosticEvidenceRef, T)],
    records: &'a [TelemetryRecord],
) -> Vec<DiagnosticOriginalRow<'a>> {
    assert_eq!(rows.len(), records.len());
    rows.iter().zip(records).map(|((reference, _), record)| DiagnosticOriginalRow { reference, record }).collect()
}

fn actor() -> ActivityObservation {
    ActivityObservation {
        session_context: None,
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: "51".into(), generation: "2020-01-01T07:00:00.1533333".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-generation".into() }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "suspended".into(),
        database: Some("app".into()),
        command: Some("INSERT".into()),
        last_request_age_ms: None,
        open_transactions: Some(0),
        elapsed_ms: Some(culprit_model::Counter::new(1_000)),
        transaction_age_ms: None,
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters::default()),
        wait: Some(ActivityWait {
            class: None,
            identified_resources: vec![ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new("5:1:99"),
            }],
            native_type: Some("PAGELATCH_EX".into()),
            elapsed_ms: Some(culprit_model::Counter::new(1_000)),
            owners: vec![],
            resources: None,
        }),
        query_hash: None,
        statement_identity: Some(NativeIdentity::new("native-statement")),
        code: None,
        client: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: None,
    }
}

fn frame(
    sequence: u64,
    rows: Vec<ActivityObservation>,
    complete: bool,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    frame_for(sequence, rows, complete, culprit_portable_roster::engine_ids::MSSQL, 1433)
}

fn frame_for(
    sequence: u64,
    rows: Vec<ActivityObservation>,
    complete: bool,
    engine: EngineId,
    port: u16,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    frame_at(sequence, sequence, rows, complete, engine, port)
}

/// The server's clock doesn't have to agree with the order of the captures.
fn frame_at(
    minute: u64,
    sequence: u64,
    rows: Vec<ActivityObservation>,
    complete: bool,
    engine: EngineId,
    port: u16,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
    let owner = crate::test_support::engine(&roster, &engine);
    let at = format!("2020-01-01T00:{minute:02}:00Z");
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: DatabaseIdentity::server(engine.clone(), "app", "fixture.invalid", port, Some("native-db".into()))
            .into(),
        source: "native-activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: None,
            epoch: Some("native-epoch".into()),
            observed_from: at.clone(),
            observed_until: at.clone(),
            at,
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: rows.len() as u32,
            counted: Default::default(),
            observations: rows.len() as u32,
            coverage: StateSourceCoverage::observed("native-activity".into(), rows.len() as u32, complete),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: format!("capture-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: "owned-outbox".into(),
            owner_epoch: "1".into(),
            sequence: sequence.to_string(),
        }),
    };
    let input = DiagnosticCaptureRef {
        capture: capture.clone(),
        manifest_sha256: digest(format!("manifest-{sequence}").as_bytes()).into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(ordinal, row)| {
            let exported =
                ExportedRecord::new_in(&source, &capture, TelemetryRecord::from(row.clone()), owner).unwrap();
            let reference =
                DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, ordinal as u32).unwrap();
            (reference, row)
        })
        .collect();
    (source, input, rows)
}

/// The same poll from another source. Its rows are named by the source, so they get their references again.
fn from_changed_source(
    mut frame: (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>),
    change: impl FnOnce(&mut CollectionDescription),
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let (source, input, rows) = &mut frame;
    change(source);
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = crate::test_support::engine(&roster, &source.target.engine());
    for (ordinal, (reference, row)) in rows.iter_mut().enumerate() {
        let exported =
            ExportedRecord::new_in(source, &input.capture, TelemetryRecord::from(row.clone()), owner).unwrap();
        *reference =
            DiagnosticEvidenceRef::from_export(source, &input.manifest_sha256, &exported, ordinal as u32).unwrap();
    }
    frame
}

fn analyze_capture(
    source: &CollectionDescription,
    parent: &DiagnosticCaptureRef,
    rows: &[super::DiagnosticOriginalRow<'_>],
    checkpoint: Option<&DiagnosticCheckpoint>,
    investigation: Option<&crate::telemetry::DiagnosticInvestigationLineage>,
) -> culprit_model::Result<crate::collector_diagnostics::DiagnosticUpdate> {
    crate::collector_diagnostics::DiagnosticAnalysisInput {
        original_activity: None,
        source,
        parent,
        controller_version: crate::telemetry::DIAGNOSTIC_CONTROLLER_VERSION,
        investigation,
        rows,
        checkpoint,
        original_history: None,
        historical_episodes: &[],
        counter_predecessors: &[],
        replication_predecessors: &[],
        on_this_server: None,
    }
    .analyze(&ActivityPolicy::default(), "2020-01-01T01:00:00Z")
    .map(|diagnosis| diagnosis.update)
}

fn observe(
    frame: &(CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>),
    before: Option<&DiagnosticCheckpoint>,
) -> DiagnosticObservationUpdate {
    let rows = frame
        .2
        .iter()
        .map(|(reference, observation)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    observe_diagnostic_activity(&frame.0, &frame.1, &rows, before, &ActivityPolicy::default(), "2020-01-01T01:00:00Z")
        .unwrap()
}

/// A long-running request opens its case only in the second poll that sees it. This is that one.
fn observe_again(
    frame: &(CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>),
) -> DiagnosticObservationUpdate {
    observe(frame, Some(&super::a_second_earlier(&frame.0, &frame.1)))
}

#[test]
fn the_observation_batch_rejects_a_valid_row_from_another_capture_before_planning() {
    let source = frame(1, vec![actor()], true);
    let observed = observe(&source, None);
    let episode = &observed.checkpoint.episodes[0];
    let (_, other, _) = frame(2, vec![actor()], true);
    for input in [&source.1, &other] {
        let at = &episode.first_seen_at;
        let mut batch = super::Baseline::admit(None, &[], &episode.scope, input, at, "2020-01-01T01:00:00Z").unwrap();
        let mut planned = false;
        let result = batch.observe(&episode.signal, &episode.first, |_, _| {
            planned = true;
            Ok(())
        });
        assert_eq!(result.is_ok(), input == &source.1);
        assert_eq!(planned, input == &source.1);
    }
}

/// Another request of its own session that waits for the page of [`actor`].
fn page_waiter(session: &str, waited_ms: u64) -> ActivityObservation {
    let mut row = actor();
    row.key.session.id = session.into();
    row.statement_identity = Some(NativeIdentity::new(format!("statement of {session}")));
    row.wait.as_mut().unwrap().elapsed_ms = Some(culprit_model::Counter::new(waited_ms));
    row
}

/// The next poll is the one that finds the page quiet for long enough.
fn after_fifteen_quiet_minutes(checkpoint: &DiagnosticCheckpoint) -> DiagnosticCheckpoint {
    let mut later = checkpoint.clone();
    let polled = later.watches.iter().last().unwrap().partition.clone();
    let reached = &mut later.watches.of_mut(&polled).unwrap().reached;
    reached.polls += 15;
    reached.covered_ms = culprit_model::Counter::new(reached.covered_ms.get() + 15 * 60_000);
    later
}

#[test]
fn a_poll_that_cannot_tell_whether_a_page_is_quiet_leaves_its_incident_uncertain() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let unsure = observe(&frame(2, vec![], false), Some(&first.checkpoint));
    assert_eq!(unsure.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain);
    let quiet = observe(&frame(3, vec![], true), Some(&unsure.checkpoint));
    assert_eq!(quiet.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain, "one poll without it");
    let again = observe(&frame(4, vec![page_waiter("70", 5)], true), Some(&quiet.checkpoint));
    assert_eq!(again.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Active);
    let clock_went_back = observe(
        &frame_at(2, 5, vec![], true, culprit_portable_roster::engine_ids::MSSQL, 1433),
        Some(&again.checkpoint),
    );
    assert_eq!(clock_went_back.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain);
}

#[test]
fn everybody_who_waits_for_one_page_is_one_incident_until_it_was_quiet_for_fifteen_minutes() {
    let first =
        observe(&frame(1, vec![page_waiter("51", 3), page_waiter("52", 1_040), page_waiter("53", 9)], true), None);
    let [opened] = first.checkpoint.episodes.as_slice() else { panic!("one page, one incident") };
    let request = |reference: &DiagnosticEvidenceRef| match &reference.native_key {
        culprit_protocol::NativeRecordIdentity::Activity(key) => key.session.id.clone(),
        _ => panic!("a request shows it"),
    };
    let seen = |episode: &DiagnosticEpisode| {
        let case = episode.seen_waits().unwrap();
        (case.samples, case.polls, case.most_waiting, case.waiting)
    };
    assert_eq!((request(&opened.first).as_str(), seen(opened)), ("52", (1, 1, 3, 3)));

    let quiet = observe(&frame(2, vec![], true), Some(&first.checkpoint));
    assert!(quiet.revisions.is_empty(), "one poll without the wait says nothing");
    let later = observe(&frame(3, vec![page_waiter("70", 5)], true), Some(&quiet.checkpoint));
    let [goes_on] = later.checkpoint.episodes.as_slice() else { panic!("the same incident goes on") };
    assert_eq!((&goes_on.id, goes_on.lifecycle), (&opened.id, DiagnosticLifecycle::Active));
    assert_eq!((request(&goes_on.latest).as_str(), seen(goes_on)), ("70", (2, 3, 3, 4)));

    let last_seen = goes_on.last_seen_at.clone();

    let mut checkpoint = later.checkpoint;
    for minute in 4..18 {
        let poll = observe(&frame(minute, vec![], true), Some(&checkpoint));
        assert!(poll.revisions.is_empty(), "minute {minute}");
        checkpoint = poll.checkpoint;
    }
    let over = observe(&frame(18, vec![], true), Some(&checkpoint));
    let [ended] = over.revisions.as_slice() else { panic!("fifteen quiet minutes end it") };
    assert_eq!((&ended.episode.id, ended.episode.lifecycle), (&opened.id, DiagnosticLifecycle::Resolved));
    let again = observe(&frame(19, vec![page_waiter("80", 1_005)], true), Some(&over.checkpoint));
    let [new] = again.checkpoint.episodes.as_slice() else { panic!("a new incident") };
    let earlier = new.seen_waits().and_then(|case| case.earlier.as_ref()).unwrap();
    assert_ne!(new.id, opened.id);
    assert_eq!((&earlier.id, &earlier.last_seen_at), (&opened.id, &last_seen));
}

#[test]
fn a_question_that_came_too_late_is_asked_again_about_the_next_request_that_waits() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let mut late = first.checkpoint;
    late.episodes[0].analysis = DiagnosticAnalysisStatus::Unresolved;
    late.episodes[0].issue = Some(DiagnosticAnalysisIssue::NativeContextGone);
    let second = observe(&frame(2, vec![page_waiter("70", 5)], true), Some(&late));
    let [(id, focus)] = second.focuses.as_slice() else { panic!("the second sample asks again") };
    assert_eq!(id, &late.episodes[0].id);
    assert_eq!(focus.page_wait().unwrap().participant.original.key.session.id, "70");
    let mut late = second.checkpoint;
    late.episodes[0].analysis = DiagnosticAnalysisStatus::Unresolved;
    late.episodes[0].issue = Some(DiagnosticAnalysisIssue::NativeContextGone);
    let third = observe(&frame(3, vec![page_waiter("71", 5)], true), Some(&late));
    assert!(third.focuses.is_empty(), "the third one doesn't, the fourth one will");
}

#[test]
fn an_empty_baseline_still_requires_an_analysis_clock() {
    let (source, input, _) = frame(1, vec![], true);
    for invalid_at in ["", "not-a-clock", "2020-01-01"] {
        assert!(
            observe_diagnostic_activity(&source, &input, &[], None, &ActivityPolicy::default(), invalid_at).is_err()
        );
    }
    let empty =
        observe_diagnostic_activity(&source, &input, &[], None, &ActivityPolicy::default(), "2020-01-01T01:00:00Z")
            .unwrap();
    assert!(empty.revisions.is_empty());
    assert!(empty.checkpoint.episodes.is_empty());
}

#[test]
fn native_wait_signals_keep_the_original_tag_and_require_the_recording_engine() {
    use culprit_model::{OwnerVisitor, OwnerWalkError};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};
    use culprit_protocol::ActivityWaitClass;
    let mut pg = actor();
    let wait = pg.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::SubtransactionMetadata);
    wait.native_type = Some("LWLock: SubtransSLRU".into());
    wait.identified_resources.clear();
    let mut grant = actor();
    let wait = grant.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::ExecutionGrant);
    wait.native_type = Some("RESOURCE_SEMAPHORE".into());
    wait.identified_resources.clear();
    fn signals(point: &ActivityObservation, engine: EngineId) -> Vec<DiagnosticSignal> {
        super::signals(point, None, false, &ActivityPolicy::default(), engine)
    }
    for (point, owner, foreign, kind) in [
        (actor(), MSSQL, POSTGRES, "page-wait"),
        (grant, MSSQL, POSTGRES, "request-memory"),
        (pg, POSTGRES, MSSQL, "transaction-metadata-wait"),
    ] {
        assert!(signals(&point, foreign).is_empty());
        assert!(signals(&point, MYSQL).is_empty());
        let selected = signals(&point, owner.clone());
        let [signal] = selected.as_slice() else { panic!("expected one wait signal for {owner:?}") };
        assert!(signal.is_valid());
        let value = serde_json::to_value(signal).unwrap();
        assert_eq!(value["kind"], kind);
        assert_eq!(value["key"], serde_json::to_value(&point.key).unwrap());
        assert_eq!(value["statement_identity"], serde_json::to_value(&point.statement_identity).unwrap());
        let wire = serde_json::to_vec(signal).unwrap();
        assert!(wire.starts_with(format!(r#"{{"kind":"{kind}","key":"#).as_bytes()));
        let restored: DiagnosticSignal = serde_json::from_slice(&wire).unwrap();
        assert_eq!(signal, &restored);
        assert_eq!(signal.key().unwrap(), restored.key().unwrap());
        assert!(OwnerVisitor::walk(&restored, &mut |id| id == &owner).is_ok());
        assert_eq!(OwnerVisitor::walk(&restored, &mut |id| id != &owner), Err(OwnerWalkError::Refused));
        let mut extra = value;
        extra["ambiguous"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<DiagnosticSignal>(extra).is_err());
    }
}

#[test]
fn client_output_episode_uses_the_producer_source_owner() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe_lookups;

    for (engine, port, native_wait) in [
        (culprit_portable_roster::engine_ids::POSTGRES, 5432, "Client: ClientWrite"),
        (culprit_portable_roster::engine_ids::MSSQL, 1433, "ASYNC_NETWORK_IO"),
    ] {
        let episode = client_output_episode(engine.clone(), port, native_wait);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        assert!(episode.is_valid());
        assert_eq!(observe_lookups(|| roster.admit_value(&episode)), (Ok(()), 1, 1, 0));
        assert_eq!(roster.admit_value(&episode.signal), Err(ValueAdmissionError::InvalidValue));
        let copy = episode.with_questions(Vec::<crate::telemetry::publication::PublishedQuestion>::new());
        assert_eq!(roster.admit_value(&copy), Ok(()), "nobody could read what the archive shows of it");

        let excluding =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let refused = ValueAdmissionError::Refused(excluding.resolve(&engine).unwrap_err());
        assert_eq!(observe_lookups(|| excluding.admit_value(&episode)), (Err(refused), 1, 0, 0));
    }
}

/// The key, the scope and the statement have the form that the engine's own poll gives them, or it wouldn't find the
/// request again.
fn client_output_actor(engine: &EngineId, native_wait: &str) -> ActivityObservation {
    let mut row = actor();
    if *engine == culprit_portable_roster::engine_ids::POSTGRES {
        let (connected, began) = ("2020-01-01T11:50:00.000001Z", "2020-01-01T11:55:00.000001Z");
        row.key.session.generation = connected.into();
        row.key.request = Some(NativeActivityIdentity { id: "statement".into(), generation: began.into() });
        row.scope = ActivityScopeBasis::SessionDatabase;
        let session = &row.key.session.id;
        row.statement_identity =
            Some(culprit_postgres_knowledge::family::activity::statement_identity(session, connected, began));
    }
    if *engine == culprit_portable_roster::engine_ids::MSSQL {
        let began = "2020-01-01T07:55:00.1533333";
        row.key.request = Some(NativeActivityIdentity { id: "0".into(), generation: began.into() });
        row.statement_identity =
            culprit_mssql::request_work::mssql_request_statement_identity(&"A1".repeat(64), 0, -1, 7);
    }
    let wait = row.wait.as_mut().unwrap();
    wait.native_type = Some(native_wait.into());
    wait.identified_resources.clear();
    row
}

type Frame = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>);

/// The same poll, and it says which process of the server answered. Nobody asks about a request without that.
fn of_a_known_process(frame: Frame) -> Frame {
    from_changed_source(frame, |source| {
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
        snapshot.database_writable = Some(true);
        source.partition = SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: source.target.engine(),
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("servers"),
                native: NativeIdentity::new("one-of-them"),
            }),
            epoch: snapshot.epoch.clone(),
        };
    })
}

fn client_output_episode(engine: EngineId, port: u16, native_wait: &str) -> DiagnosticEpisode {
    let row = client_output_actor(&engine, native_wait);
    observe(&frame_for(1, vec![row], true, engine, port), None)
        .checkpoint
        .episodes
        .into_iter()
        .find(|episode| matches!(episode.signal, DiagnosticSignal::ClientResultOutput { .. }))
        .unwrap()
}

/// The poll knows whom the request waited for. Nobody has measured any memory yet, and PostgreSQL never does.
#[test]
fn the_title_of_an_incident_about_a_waiting_client_says_only_what_the_poll_saw() {
    use culprit_checks::views::incident_history::ReportedEpisode;
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    for (engine, port, native_wait) in [(POSTGRES, 5432, "Client: ClientWrite"), (MSSQL, 1433, "ASYNC_NETWORK_IO")] {
        let title = client_output_episode(engine, port, native_wait).native_guidance().condition.render();
        assert_eq!(title, "A request waited for its client to take the rows");
    }
}

#[test]
fn shared_output_wait_owes_a_live_reservation_read_only_on_its_native_owner() {
    use crate::telemetry::SourceReadQuestion;
    use culprit_mssql_portable::capture::MssqlQuestion;
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    let reservation = SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention);
    for (engine, port, native_wait, owes_reservation) in
        [(POSTGRES, 5432, "Client: ClientWrite", false), (MSSQL, 1433, "ASYNC_NETWORK_IO", true)]
    {
        let row = client_output_actor(&engine, native_wait);
        let frame = of_a_known_process(frame_for(1, vec![row], true, engine.clone(), port));
        let observed = observe(&frame, None);
        let active = observed
            .checkpoint
            .episodes
            .iter()
            .find(|episode| matches!(episode.signal, DiagnosticSignal::ClientResultOutput { .. }))
            .unwrap();
        assert_eq!(active.lifecycle, DiagnosticLifecycle::Active);
        assert_eq!(active.analysis, DiagnosticAnalysisStatus::Pending, "{engine:?}: {:?}", active.issue);
        assert!(active.source_reads.is_empty());
        assert_eq!(active.has_question(reservation), owes_reservation, "{engine:?}");
        assert!(active.has_owed_question(), "{engine:?} knows its statement");
        assert!(active.retained_in_checkpoint());

        let complete = of_a_known_process(frame_for(2, vec![], true, engine, port));
        let is_about = |revision: &&super::DiagnosticRevision| revision.episode.id == active.id;
        let just_seen = observe(&complete, Some(&observed.checkpoint));
        assert!(!just_seen.revisions.iter().any(|revision| is_about(&revision)), "it can take its rows in a moment");
        let recovered = observe(&complete, Some(&after_fifteen_quiet_minutes(&observed.checkpoint)));
        let resolved = &recovered.revisions.iter().find(is_about).unwrap().episode;
        assert_eq!(resolved.lifecycle, DiagnosticLifecycle::Resolved);
        assert_eq!(resolved.first, active.first);
        assert!(!resolved.has_owed_question());
        assert!(!resolved.retained_in_checkpoint());
    }
}

#[test]
fn client_output_malformed_revision_never_resolves_or_selects_native_policy() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe_lookups;

    let mut episode = client_output_episode(culprit_portable_roster::engine_ids::POSTGRES, 5432, "Client: ClientWrite");
    let mut wire = serde_json::to_value(&episode).unwrap();
    wire["revision"] = serde_json::json!("0");
    assert_eq!(observe_lookups(|| serde_json::from_value::<DiagnosticEpisode>(wire).is_err()), (true, 0, 0, 0));
    // Keep a well-typed but structurally inconsistent body for the roster ordering proof.
    episode.id = culprit_model::plan::digest(b"another episode");
    assert_eq!(observe_lookups(|| episode.is_valid()), (false, 0, 0, 0));
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ] {
        // A well-formed first foreign claim cannot affect the last child's structural refusal.
        assert_eq!(
            observe_lookups(|| roster.admit_value(&(&culprit_portable_roster::engine_ids::MYSQL, &episode))),
            (Err(ValueAdmissionError::InvalidValue), 0, 0, 0)
        );
    }
}

#[test]
fn client_output_requires_the_activity_population_and_its_receipt_scope() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe_lookups;

    let original = client_output_episode(culprit_portable_roster::engine_ids::MSSQL, 1433, "ASYNC_NETWORK_IO");
    let mut cleanup = original.clone();
    cleanup.scope.population = DiagnosticPopulation::Source {
        source: DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(IncidentFamily::Cleanup)),
        range: TelemetryRange::Current,
    };
    cleanup.id = cleanup.expected_id().unwrap();
    let mut other_source = original;
    other_source.scope.source.push_str("-other");
    other_source.id = other_source.expected_id().unwrap();

    for candidate in [cleanup, other_source] {
        assert!(candidate.scope.is_valid());
        assert_eq!(observe_lookups(|| candidate.is_valid()), (false, 0, 0, 0));
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
        ] {
            assert_eq!(
                observe_lookups(|| roster.admit_value(&candidate)),
                (Err(ValueAdmissionError::InvalidValue), 0, 0, 0)
            );
        }
    }
}

#[test]
fn client_output_requires_a_producer_even_for_a_well_formed_activity_envelope() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe_lookups;

    let mut episode = client_output_episode(culprit_portable_roster::engine_ids::POSTGRES, 5432, "Client: ClientWrite");
    episode.scope.target =
        DatabaseIdentity::file(culprit_portable_roster::engine_ids::SQLITE, "app", "/sample/app.db".into()).into();
    let scope_id = episode.scope.receipt_scope_id().unwrap();
    episode.first.source_scope_id = scope_id.clone();
    episode.latest.source_scope_id = scope_id;
    episode.id = episode.expected_id().unwrap();
    assert_eq!(observe_lookups(|| episode.is_valid()), (true, 0, 0, 0));
    assert_eq!(
        observe_lookups(|| culprit_portable_roster::builtin_roster().admit_value(&episode)),
        (Err(ValueAdmissionError::InvalidValue), 1, 1, 0)
    );
}

#[test]
fn an_activity_receipt_cannot_be_reassigned_by_recomputing_the_episode_id() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe_lookups;

    for row in [actor(), lock_wait_actor()] {
        let observed = observe(&frame(1, vec![row], true), None);
        let original = &observed.checkpoint.episodes[0];
        let mut population = original.clone();
        population.scope.population =
            DiagnosticPopulation::Activity { population: ActivityPopulation::DefaultDatabaseConnections };
        let mut generation = original.clone();
        generation.scope.native_epoch = Some("different-generation".into());
        let mut scope = original.clone();
        scope.scope.measurement_scope = MeasurementScope::Node;
        let mut non_activity = original.clone();
        non_activity.scope.population = DiagnosticPopulation::Source {
            source: DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(IncidentFamily::Cleanup)),
            range: TelemetryRange::Current,
        };

        for mut changed in [population, generation, scope, non_activity] {
            changed.id = changed.expected_id().unwrap();
            assert_ne!(original.id, changed.id);
            assert_eq!(observe_lookups(|| changed.is_valid()), (false, 0, 0, 0));
            assert_eq!(
                observe_lookups(|| culprit_portable_roster::builtin_roster().admit_value(&changed)),
                (Err(ValueAdmissionError::InvalidValue), 0, 0, 0)
            );
        }
    }
}

#[test]
fn a_short_native_page_wait_is_retained_without_claiming_an_owner_or_a_peak() {
    let first = observe(&frame(1, vec![actor()], true), None);
    assert_eq!(first.revisions.len(), 1);
    let episode = &first.checkpoint.episodes[0];
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.peak.is_none() && episode.report.is_none());
    assert_eq!(first.focuses.len(), 1);
    assert_eq!(
        first.focuses[0].1.page_wait().unwrap().clone().participant.original.elapsed_ms,
        Some(culprit_model::Counter::new(1_000))
    );
}

fn lock_wait_actor() -> ActivityObservation {
    let mut row = actor();
    row.waiting_on_lock = Some(true);
    row.blocking_status = ActivityBlockingStatus::Unknown;
    row.elapsed_ms = Some(culprit_model::Counter::new(40_000));
    let wait = row.wait.as_mut().unwrap();
    wait.native_type = Some("native-lock".into());
    wait.identified_resources.clear();
    row
}

#[test]
fn a_native_lock_point_does_not_require_an_owner_or_borrow_the_requests_age_as_wait_duration() {
    let mut unmeasured = lock_wait_actor();
    unmeasured.wait.as_mut().unwrap().elapsed_ms = None;
    let before = observe(&frame(1, vec![unmeasured.clone()], true), None);
    assert!(before.checkpoint.episodes.is_empty(), "the request is old, but nobody knows since when it waits");
    let original = frame(2, vec![unmeasured], true);
    let first = observe(&original, Some(&before.checkpoint));
    assert_eq!(first.checkpoint.episodes.len(), 1);
    let episode = &first.checkpoint.episodes[0];
    assert!(matches!(episode.signal, DiagnosticSignal::LockWait { .. }));
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.report.is_none() && episode.peak.is_none());
    let [(episode_id, DiagnosticFocus::Blocking { focus, .. })] = first.focuses.as_slice() else {
        panic!("one question about the exact native lock-wait request")
    };
    assert_eq!(episode_id, &episode.id);
    assert!(focus.matches_parent(&original.0, &original.2[0].1, &original.2[0].0));
    assert_eq!(focus.partition, SourcePartition::Target, "a question cannot add original native member authority");
    assert_eq!(focus.original.wait.as_ref().unwrap().elapsed_ms, None);
}

#[test]
fn unknown_lock_visibility_keeps_the_last_native_point_without_freshening_or_resolving_it() {
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let mut unknown = lock_wait_actor();
    unknown.waiting_on_lock = None;
    let update = observe(&frame(2, vec![unknown], true), Some(&first.checkpoint));
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(episode.latest, first.checkpoint.episodes[0].latest);
    assert_eq!(episode.last_seen_at, first.checkpoint.episodes[0].last_seen_at);
    assert!(episode.recovery.is_none());
}

#[test]
fn a_native_lock_point_is_independent_of_threshold_policy_changes() {
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let later = frame(2, vec![lock_wait_actor()], true);
    let rows = later
        .2
        .iter()
        .map(|(reference, observation)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let policy = ActivityPolicy { blocked_after_ms: 90000, running_after_ms: Some(180_000) };
    let update = observe_diagnostic_activity(
        &later.0,
        &later.1,
        &rows,
        Some(&first.checkpoint),
        &policy,
        "2020-01-01T01:00:00Z",
    )
    .unwrap();
    assert_eq!(update.checkpoint.episodes.len(), 1);
    assert_eq!(update.checkpoint.episodes[0].id, first.checkpoint.episodes[0].id);
    assert_eq!(update.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Active);
    assert!(update.checkpoint.episodes[0].issue.is_none());
}

#[test]
fn a_wait_that_ended_keeps_its_evidence_and_closes_its_question_and_recurrence_is_a_new_episode() {
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let recovered = observe(&frame(2, vec![], true), Some(&first.checkpoint));
    let episode = &recovered.revisions[0].episode;
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(!episode.has_owed_question() && recovered.checkpoint.episodes.is_empty());
    assert_eq!(episode.first, first.checkpoint.episodes[0].first);
    assert!(episode.recovery.is_some());
    let recurrence = observe(&frame(3, vec![lock_wait_actor()], true), Some(&recovered.checkpoint));
    let [active] = recurrence.checkpoint.episodes.as_slice() else { panic!("one new incident") };
    assert_eq!(active.lifecycle, DiagnosticLifecycle::Active);
    assert_ne!(active.id, episode.id);
}

/// The minute on the server's clock, the place in the collector's order, and the sessions.
fn sample_at(
    minute: u64,
    sequence: u64,
    sessions: &[&str],
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let rows = sessions.iter().map(|session| {
        let mut row = lock_wait_actor();
        row.key.session.id = (*session).into();
        row
    });
    frame_at(minute, sequence, rows.collect(), true, culprit_portable_roster::engine_ids::MSSQL, 1433)
}

#[test]
fn a_clock_that_goes_back_changes_no_incident_and_the_next_sample_is_diagnosed_while_it_is_still_behind() {
    let first = observe(&sample_at(10, 1, &["50"]), None);
    let [open] = &first.checkpoint.episodes[..] else { panic!("one incident") };
    let refused = observe(&sample_at(4, 2, &["50", "60"]), Some(&first.checkpoint));
    assert_eq!(refused.refusals, [culprit_protocol::DiagnosisRefusal::ClockWentBack]);
    let [left] = &refused.checkpoint.episodes[..] else { panic!("the refused sample opens nothing") };
    assert_eq!(left.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!((&left.id, &left.latest, &left.last_seen_at), (&open.id, &open.latest, &open.last_seen_at));

    let next = observe(&sample_at(5, 3, &["50", "60"]), Some(&refused.checkpoint));
    assert_eq!(next.refusals, []);
    let of_first = |episodes: &[DiagnosticEpisode]| episodes.iter().find(|episode| episode.id == open.id).cloned();
    assert_eq!(next.checkpoint.episodes.len(), 2, "the other incident opens although the clock is behind");
    assert_eq!(of_first(&next.checkpoint.episodes).as_ref(), Some(left));

    let caught_up = observe(&sample_at(11, 4, &["50", "60"]), Some(&next.checkpoint));
    let same = of_first(&caught_up.checkpoint.episodes).unwrap();
    assert_eq!(same.lifecycle, DiagnosticLifecycle::Active);
    assert!(same.last_seen_at > open.last_seen_at);
}

#[test]
fn an_incident_that_is_gone_ends_although_the_clock_never_catches_up() {
    let first = observe(&sample_at(10, 2, &["50"]), None);
    let refused = observe(&sample_at(4, 3, &[]), Some(&first.checkpoint));
    let [unsure] = &refused.checkpoint.episodes[..] else { panic!("the incident stays") };
    assert_eq!(
        (&unsure.analysis, &unsure.issue),
        (&first.checkpoint.episodes[0].analysis, &first.checkpoint.episodes[0].issue)
    );
    assert!(unsure.has_owed_question(), "the request may still be there");
    let next = observe(&sample_at(5, 4, &[]), Some(&refused.checkpoint));
    let [ended] = &next.revisions[..] else { panic!("one incident ends") };
    assert_eq!(ended.episode.id, first.checkpoint.episodes[0].id);
    assert_eq!(ended.episode.lifecycle, DiagnosticLifecycle::Resolved);
    // A sample that was also collected earlier proves nothing.
    let earlier = observe(&sample_at(5, 1, &[]), Some(&refused.checkpoint));
    assert_eq!(earlier.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain);
}

#[test]
fn revision_construction_cannot_rewrite_the_start_regress_the_clock_or_reopen_a_resolved_episode() {
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let later = observe(&frame(3, vec![lock_wait_actor()], true), Some(&first.checkpoint));
    let before = &later.checkpoint.episodes[0];
    assert!(super::DiagnosticRevision::between(Some(before), before.clone(), "not-a-clock").is_err());
    let rejected = |original: &DiagnosticEpisode, changed: DiagnosticEpisode| {
        assert!(changed.is_valid(), "each proposed episode must be individually admissible");
        assert!(super::DiagnosticRevision::between(Some(original), changed, "2020-01-01T01:00:00Z").is_err());
    };
    let mut rewritten = before.clone();
    rewritten.first_seen_at = culprit_model::UtcInstant::parse("2020-01-01T00:02:00Z").unwrap();
    rejected(before, rewritten);
    let mut regressed = before.clone();
    regressed.latest = first.checkpoint.episodes[0].latest.clone();
    regressed.last_seen_at = before.first_seen_at.clone();
    rejected(before, regressed);
    let mut freshened = before.clone();
    freshened.last_seen_at = culprit_model::UtcInstant::parse("2020-01-01T00:04:00Z").unwrap();
    rejected(before, freshened);

    let closed = observe(&frame(4, vec![], true), Some(&later.checkpoint));
    let resolved = &closed.revisions[0].episode;
    let mut reopened = resolved.clone();
    reopened.lifecycle = DiagnosticLifecycle::Active;
    reopened.recovery = None;
    rejected(resolved, reopened);
    let mut rewritten_peak = resolved.clone();
    rewritten_peak.peak = Some(before.first.clone());
    rejected(resolved, rewritten_peak);
}

#[test]
fn a_declared_complete_activity_frame_cannot_prove_absence_after_a_stop_or_source_error() {
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let active = &first.checkpoint.episodes[0];
    for (error, stop) in [
        (Some(culprit_model::ErrorCode::PermissionDenied), None),
        (None, Some(culprit_model::error_detail::CollectionStop::Cancelled)),
    ] {
        let mut later = frame(2, vec![], true);
        let SourceObservation::Activity { snapshot, .. } = &mut later.0.observation else { panic!() };
        snapshot.coverage.error_code = error;
        snapshot.coverage.stopped = stop;
        later.1.source_scope_id = later.0.captured_range().unwrap().scope_id;
        let proposed = DiagnosticRecoveryProof::CompleteScope { capture: later.1.clone() };
        assert!(!active.matches_recovery_header(&proposed, &later.0, &later.1, None));
        let next = observe(&later, Some(&first.checkpoint));
        let uncertain = &next.checkpoint.episodes[0];
        assert_eq!(uncertain.lifecycle, DiagnosticLifecycle::Uncertain);
        assert!(uncertain.recovery.is_none());
        assert_eq!(uncertain.latest, active.latest);
        assert!(uncertain.has_owed_question(), "the request may still be there");
        let recovered = observe(&frame(3, vec![], true), Some(&next.checkpoint));
        assert_eq!(recovered.revisions[0].episode.lifecycle, DiagnosticLifecycle::Resolved);
    }
}

#[test]
fn partial_absence_never_resolves_and_later_qualified_evidence_can_finish_recovery() {
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let partial = observe(&frame(2, vec![], false), Some(&first.checkpoint));
    let episode = &partial.checkpoint.episodes[0];
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(episode.recovery.is_none());
    assert_eq!(episode.last_seen_at, first.checkpoint.episodes[0].last_seen_at);
    assert!(episode.has_owed_question(), "the request may still be there");
    let recovered = observe(&frame(3, vec![], true), Some(&partial.checkpoint));
    assert_eq!(recovered.revisions[0].episode.lifecycle, DiagnosticLifecycle::Resolved);
}

/// The poll that saw the trouble had everybody. The next one doesn't show it, and lacks sessions in one way or another.
#[test]
fn a_poll_that_lacks_sessions_says_why_the_incident_that_it_misses_stays_open() {
    type Change = fn(&mut ActivitySnapshotDescription);
    let first = observe(&frame(1, vec![lock_wait_actor()], true), None);
    let told = |update: &DiagnosticObservationUpdate| {
        let episode = &update.checkpoint.episodes[0];
        (episode.lifecycle, episode.unseen_end.as_ref().map(|unseen| unseen.why.clone()))
    };
    assert_eq!(told(&first), (DiagnosticLifecycle::Active, None));
    let lacks = |sequence, change: Change| {
        let mut poll = frame(sequence, vec![], false);
        let SourceObservation::Activity { snapshot, .. } = &mut poll.0.observation else { panic!("a poll") };
        change(snapshot);
        poll
    };
    let at_its_limit: Change = |poll| {
        (poll.native_rows, poll.coverage.stopped) = (700, Some(culprit_protocol::CollectionStop::RowLimit));
    };
    // The server counted who runs a request, and 700 of them are more than a poll takes.
    let all_run: Change = |poll| {
        (poll.native_rows, poll.coverage.stopped) = (700, Some(culprit_protocol::CollectionStop::RowLimit));
        poll.counted.running = Some(700);
    };
    let limit = ReadLacks::Limit { taken: 0 };
    for (change, why) in [(at_its_limit, limit.clone()), (all_run, limit), (|_| (), ReadLacks::Part)] {
        let missed = observe(&lacks(2, change), Some(&first.checkpoint));
        assert_eq!(told(&missed), (DiagnosticLifecycle::Uncertain, Some(why)));
        assert!(observe(&lacks(3, change), Some(&missed.checkpoint)).revisions.is_empty(), "it says nothing new");
        let recovered = observe(&frame(3, vec![], true), Some(&missed.checkpoint));
        let ended = &recovered.revisions[0].episode;
        assert_eq!((ended.lifecycle, &ended.unseen_end), (DiagnosticLifecycle::Resolved, &None));
    }
}

#[test]
fn a_visible_actor_with_unknown_lock_details_cannot_resolve_a_prior_blocking_incident() {
    let mut blocked = actor();
    blocked.wait.as_mut().unwrap().identified_resources.clear();
    blocked
        .wait
        .as_mut()
        .unwrap()
        .owners
        .push(ActivityWaitOwner::Session { id: "52".into(), generation: Some("2020-01-01T07:02:00.1533333".into()) });
    blocked.wait.as_mut().unwrap().elapsed_ms = Some(culprit_model::Counter::new(120_000));
    let first = observe(&frame(1, vec![blocked.clone()], true), None);
    assert!(first.checkpoint.episodes.iter().any(|episode| matches!(
        episode.signal,
        DiagnosticSignal::Activity { condition: ActivityCondition::Blocked, .. }
    )));
    blocked.blocking_status = ActivityBlockingStatus::Unknown;
    blocked.wait = None;
    let later = observe(&frame(2, vec![blocked], true), Some(&first.checkpoint));
    assert!(
        later
            .checkpoint
            .episodes
            .iter()
            .all(|episode| episode.lifecycle == DiagnosticLifecycle::Uncertain && episode.recovery.is_none())
    );
}

#[test]
fn a_recycled_native_epoch_cannot_clear_an_older_episode() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let mut later = frame(2, vec![], true);
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut later.0.observation else {
        panic!()
    };
    native.epoch = Some("another-native-epoch".into());
    later.1.source_scope_id = later.0.captured_range().unwrap().scope_id;
    let next = observe(&later, Some(&first.checkpoint));
    assert_eq!(next.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(next.checkpoint.episodes[0].recovery.is_none());
    assert!(next.checkpoint.episodes[0].has_owed_question(), "after a failover, an empty list says nothing about it");
}

#[test]
fn a_different_native_population_or_measurement_scope_cannot_resolve_an_older_actor() {
    let first = observe(&frame(1, vec![actor()], true), None);
    for change_population in [true, false] {
        let mut later = frame(2, vec![], true);
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut later.0.observation
        else {
            panic!()
        };
        if change_population {
            native.population = ActivityPopulation::DefaultDatabaseConnections;
        } else {
            native.scope = MeasurementScope::Node;
        }
        later.1.source_scope_id = later.0.captured_range().unwrap().scope_id;
        assert_ne!(later.1.source_scope_id, first.checkpoint.episodes[0].first.source_scope_id);
        let update = observe(&later, Some(&first.checkpoint));
        assert_eq!(update.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Uncertain);
        assert!(update.checkpoint.episodes[0].recovery.is_none());
    }
}

#[test]
fn a_different_native_row_cannot_borrow_an_authenticated_receipt() {
    let original = frame(1, vec![actor()], true);
    let mut forged = original.2[0].1.clone();
    forged.key.session.id = "99".into();
    let rows = [DiagnosticActivityRow { reference: &original.2[0].0, observation: &forged }];
    assert!(
        observe_diagnostic_activity(
            &original.0,
            &original.1,
            &rows,
            None,
            &ActivityPolicy::default(),
            "2020-01-01T01:00:00Z"
        )
        .is_err()
    );
}

#[test]
fn changing_a_threshold_keeps_the_old_policy_and_cannot_claim_native_recovery() {
    let mut running = actor();
    running.wait = None;
    running.elapsed_ms = Some(culprit_model::Counter::new(390_000));
    let mut first = observe_again(&frame(1, vec![running.clone()], true));
    running.elapsed_ms = Some(culprit_model::Counter::new(420_000));
    let later = frame(2, vec![running], true);
    let rows = later
        .2
        .iter()
        .map(|(reference, observation)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let policy = ActivityPolicy { running_after_ms: Some(480_000), ..Default::default() };
    // What the search for its question found stays, unless that ends by itself.
    use DiagnosticAnalysisIssue::{BudgetExhausted, EvidenceUnavailable, NoGapBetweenPolls, PolicyChanged};
    use DiagnosticAnalysisStatus::{Deferred, Partial, Pending};
    for (analysis, known, says) in [
        (Pending, None, PolicyChanged),
        (Deferred, Some(NoGapBetweenPolls), PolicyChanged),
        (Deferred, Some(EvidenceUnavailable), EvidenceUnavailable),
        (Partial, Some(BudgetExhausted), BudgetExhausted),
    ] {
        let episode = &mut first.checkpoint.episodes[0];
        (episode.analysis, episode.issue) = (analysis, known);
        let update = observe_diagnostic_activity(
            &later.0,
            &later.1,
            &rows,
            Some(&first.checkpoint),
            &policy,
            "2020-01-01T01:00:00Z",
        )
        .unwrap();
        assert_eq!(update.checkpoint.episodes.len(), 1);
        let episode = &update.checkpoint.episodes[0];
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
        assert_eq!(episode.issue, Some(says));
        assert!(
            matches!(&episode.signal, DiagnosticSignal::Activity { policy, .. } if *policy == ActivityPolicy::default())
        );
        assert!(episode.recovery.is_none());
    }
}

fn page_record(page: &PageWaitObservation) -> TelemetryRecord {
    TelemetryRecord::Operational(crate::Observation::engine_sample(
        page.source.clone(),
        page.key().unwrap(),
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(page.clone()))),
    ))
}

fn focus_frame(
    focus: ActivityWaitFocus,
    request: PageWaitRequestState,
    wait: PageWaitRelation,
    pages: Vec<PageWaitObservation>,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, PageWaitObservation)>) {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, mut input, _) = frame(2, vec![], true);
    source.target = focus.participant().target.clone();
    source.partition = focus.participant().partition.clone();
    source.source = culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into();
    source.observation = SourceObservation::engine_snapshot(
        StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            observed_from: "2020-01-01T00:02:00Z".into(),
            observed_until: "2020-01-01T00:02:02Z".into(),
            records: pages.len() as u32,
            sources: vec![StateSourceCoverage::observed(
                culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
                pages.len() as u32,
                false,
            )],
        },
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope {
            result: Box::new(ActivityWaitFocusResult {
                focus,
                observed_from: "2020-01-01T00:02:00Z".into(),
                observed_until: "2020-01-01T00:02:02Z".into(),
                source: FocusSourceState::Matched,
                request,
                wait,
                waiters: None,
            }),
        }),
    );
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    let rows = pages
        .into_iter()
        .enumerate()
        .map(|(ordinal, page)| {
            let record = page_record(&page);
            let exported = ExportedRecord::new_in(
                &source,
                &input.capture,
                record,
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            (
                DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, ordinal as u32).unwrap(),
                page,
            )
        })
        .collect();
    (source, input, rows)
}

#[test]
fn an_empty_focused_checkpoint_requires_a_valid_clock_and_the_current_controller() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let (source, input, _) = focus_frame(
        first.focuses[0].1.page_wait().unwrap().clone(),
        PageWaitRequestState::Missing,
        PageWaitRelation::Unqualified,
        vec![],
    );
    let mut previous = first.checkpoint;
    previous.episodes.clear();
    let analyze = |checkpoint: &DiagnosticCheckpoint, at: &str| {
        analyze_diagnostic_own_answer(&source, &input, &[], checkpoint, at, None, None)
    };
    let valid_at = "2020-01-01T01:00:00Z";
    let update = analyze(&previous, valid_at).unwrap();
    assert!(update.revisions.is_empty());
    assert_eq!(update.checkpoint.input, input);
    assert!(analyze(&previous, "not-a-clock").is_err());
    previous.controller_version += 1;
    assert!(analyze(&previous, valid_at).is_err());
}

#[test]
fn a_request_that_a_question_missed_leaves_the_incident_open_without_an_answer() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let focused = focus_frame(
        first.focuses[0].1.page_wait().unwrap().clone(),
        PageWaitRequestState::Missing,
        PageWaitRelation::Unqualified,
        vec![],
    );
    let update = analyze_diagnostic_own_answer(
        &focused.0,
        &focused.1,
        &[],
        &first.checkpoint,
        "2020-01-01T01:00:00Z",
        None,
        None,
    )
    .unwrap();
    assert_eq!(update.revisions.len(), 1);
    assert_eq!(update.checkpoint.episodes, [update.revisions[0].episode.clone()], "others may wait for the page soon");
    let episode = &update.revisions[0].episode;
    assert_eq!(episode.first, first.checkpoint.episodes[0].first);
    assert_eq!(episode.last_seen_at, first.checkpoint.episodes[0].last_seen_at);
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.recovery, None);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(episode.report.is_none());
}

#[test]
fn complete_scope_recovery_proof_cannot_clear_a_newer_positive_observation_or_a_malformed_clock() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let newer = observe(&frame(3, vec![actor()], true), Some(&first.checkpoint));
    let episode = &newer.checkpoint.episodes[0];
    let late = frame(2, vec![], true);
    let fresh = frame(4, vec![], true);
    for (capture, accepted) in [(&late, false), (&fresh, true)] {
        let proof = DiagnosticRecoveryProof::CompleteScope { capture: capture.1.clone() };
        assert_eq!(episode.matches_recovery_header(&proof, &capture.0, &capture.1, None), accepted);
    }
    let proof = DiagnosticRecoveryProof::CompleteScope { capture: fresh.1.clone() };
    let mut malformed = serde_json::to_value(episode).unwrap();
    malformed["last_seen_at"] = serde_json::json!("unrecorded-native-clock");
    assert!(serde_json::from_value::<crate::telemetry::DiagnosticEpisode>(malformed).is_err());
    let mut source = fresh.0;
    let SourceObservation::Activity { snapshot, header: None, scope: None } = &mut source.observation else { panic!() };
    snapshot.at = "unrecorded-native-clock".into();
    assert!(!episode.matches_recovery_header(&proof, &source, &fresh.1, None));
}

#[test]
fn a_later_focused_frame_keeps_its_own_counters_and_never_manufactures_an_owner() {
    let first = observe(&frame(1, vec![actor()], true), None);
    let focus = first.focuses[0].1.page_wait().unwrap().clone();
    let mut request = focus.participant().original.clone();
    request.elapsed_ms = Some(culprit_model::Counter::new(121_000));
    request.session_counters.logical_reads = Some(culprit_model::Counter::new(99));
    let page = PageWaitObservation {
        task_wait: None,
        source: culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
        observed_from: "2020-01-01T00:02:00Z".into(),
        observed_until: "2020-01-01T00:02:01Z".into(),
        request,
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
        resource: focus.resource.clone(),
        observed_address: None,
        resolution: PageWaitResolution::Unavailable,
        target: None,
        index_operations: None,
        read_once: None,
    };
    let focused =
        focus_frame(focus.clone(), PageWaitRequestState::SameStatement, PageWaitRelation::OriginalObserved, vec![page]);
    let records = focused.2.iter().map(|(_, page)| page_record(page)).collect::<Vec<_>>();
    let rows = original_rows(&focused.2, &records);
    let update = analyze_diagnostic_own_answer(
        &focused.0,
        &focused.1,
        &rows,
        &first.checkpoint,
        "2020-01-01T01:00:00Z",
        None,
        None,
    )
    .unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::EvidenceUnavailable));
    assert_eq!(episode.first, first.checkpoint.episodes[0].first);
    assert_eq!(focus.participant().original.elapsed_ms, Some(culprit_model::Counter::new(1_000)));
    assert_eq!(episode.report.as_ref().unwrap().evidence(), &focused.2[0].0);
    let mut substituted = focused.2[0].1.clone();
    substituted.request.statement_identity = Some(NativeIdentity::new("different-statement"));
    let mut renamed = page_record(&focused.2[0].1);
    let TelemetryRecord::Operational(point) = &mut renamed else { unreachable!() };
    point.key = "other-page".into();
    for record in [page_record(&substituted), renamed] {
        let rows = [DiagnosticOriginalRow { reference: &focused.2[0].0, record: &record }];
        assert!(
            analyze_diagnostic_own_answer(
                &focused.0,
                &focused.1,
                &rows,
                &first.checkpoint,
                "2020-01-01T01:00:00Z",
                None,
                None
            )
            .is_err()
        );
    }
}

#[test]
fn export_refuses_checkpoint_and_revision_bindings_before_normalized_shape() {
    let roster = culprit_portable_roster::builtin_roster();
    let baseline = frame(1, vec![actor()], true);
    let update = observe(&baseline, None);
    let checkpoint = update.checkpoint;
    let revision = update.revisions.into_iter().next().unwrap();
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: checkpoint.controller_version,
        target: checkpoint.target,
        input: checkpoint.input,
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: checkpoint.episodes,
    };
    part.id = part.expected_id().unwrap();
    let episode_scope = &revision.episode.scope;
    let header = DiagnosticCaptureDescription {
        refusals: Default::default(),
        controller_version: part.controller_version,
        parent: part.input.clone(),
        step_id: digest(b"step"),
        analyzed_at: revision.analyzed_at.clone(),
        records: 1,
        checkpoint_records: 1,
        scope_bindings: [(episode_scope.binding_key().unwrap(), episode_scope.clone())].into(),
    };
    let source = CollectionDescription {
        source: DIAGNOSTICS_SOURCE.into(),
        observation: SourceObservation::Diagnostics(header.clone()),
        ..baseline.0.clone()
    };
    let altered =
        |header| CollectionDescription { observation: SourceObservation::Diagnostics(header), ..source.clone() };
    let foreign_target = CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "foreign",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        ..source.clone()
    };
    let mut foreign_parent = header.clone();
    foreign_parent.parent.manifest_sha256 = digest(b"another parent").into();
    let foreign_parent = altered(foreign_parent);
    let wrong_controller =
        altered(DiagnosticCaptureDescription { controller_version: header.controller_version + 1, ..header.clone() });
    let another_step = altered(DiagnosticCaptureDescription {
        analyzed_at: culprit_model::UtcInstant::parse("2020-01-01T09:00:00Z").unwrap(),
        ..header.clone()
    });
    let missing_scope = altered(DiagnosticCaptureDescription { scope_bindings: Default::default(), ..header });
    let corrupt = DiagnosticCheckpointPart { id: String::new(), ..part.clone() };
    let recorded = |revision: DiagnosticRevision| {
        TelemetryRecord::Operational(crate::Observation::sample(
            DIAGNOSTICS_SOURCE,
            revision.id.clone(),
            crate::ObservationBody::DiagnosticRevision(Box::new(revision)),
        ))
    };
    let renamed = recorded(DiagnosticRevision { id: digest(b"another revision"), ..revision.clone() });
    let revision = recorded(revision);
    let checkpoint = TelemetryRecord::DiagnosticCheckpoint(part);

    // A capture is whole only if its checkpoint and each revision belong to it.
    let is_whole = |source: &CollectionDescription, revision: &TelemetryRecord| {
        let references: ObservationReferences = [&checkpoint, revision].into_iter().collect();
        references.coverage(true, Some(source)).integrity_complete
    };
    assert!(is_whole(&source, &revision));
    assert!(!is_whole(&source, &renamed));
    assert!(!is_whole(&another_step, &revision));

    assert!(
        checkpoint
            .clone()
            .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .is_ok()
    );
    assert!(
        revision
            .clone()
            .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .is_ok()
    );

    let mut seen = std::collections::BTreeSet::new();
    for (record, source, expected) in [
        (&TelemetryRecord::DiagnosticCheckpoint(corrupt), &foreign_target, "telemetry.export.checkpoint_valid"),
        (&checkpoint, &foreign_target, "telemetry.export.checkpoint_target_matches"),
        (&checkpoint, &foreign_parent, "telemetry.export.checkpoint_parent_matches"),
        (&checkpoint, &wrong_controller, "telemetry.export.checkpoint_controller_matches"),
        (&checkpoint, &missing_scope, "telemetry.export.checkpoint_scopes_match"),
        (&revision, &wrong_controller, "telemetry.export.revision_controller_matches"),
        (&revision, &foreign_target, "telemetry.export.revision_target_matches"),
        (&revision, &missing_scope, "telemetry.export.revision_scope_matches"),
    ] {
        let error = record
            .clone()
            .into_export(source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        let rule = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(rule, expected);
        assert!(seen.insert(rule.to_owned()), "{rule}");
    }
}
