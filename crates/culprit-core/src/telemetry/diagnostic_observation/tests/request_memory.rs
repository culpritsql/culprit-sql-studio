use super::{
    ActivityBlockingStatus, ActivityObservation, CaptureIdentity, CaptureRevision, CollectionDescription,
    DefinitionPayload, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticCheckpoint,
    DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticObservationUpdate, DiagnosticSignal,
    ExportedRecord, MeasurementScope, NativeIdentity, SnapshotDataset, SourceContinuity, SourceObservation,
    SourcePartition, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, actor, digest,
    limits::resource_waiters, observe,
};
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::EngineDiagnosis;
use crate::telemetry::EngineFocus;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityRequestFocus, ActivityRequestMemoryFocusResult, DiagnosticFocus,
    DiagnosticOriginalRow, DiagnosticReport, ExecutionGrantObservation, MAX_DIAGNOSTIC_INPUTS, MssqlDiagnosticFocus,
    SessionNativeContext, activity::tests::native_session_context, analyze_diagnostic_own_answer,
};
use crate::telemetry::{EngineSignal, MssqlDiagnosticSignal, SourceReadQuestion};
use culprit_model::Counter;
use culprit_model::coverage::{CostliestPart, SourcePart};
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::activity::session_context::MssqlRequestExecution;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::request_work::memory::{ExecutionGrantQueue, ExecutionGrantState, RequestGrantAssociation};
use culprit_mssql::test_support::statement;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::activity::{ChainAnswer, ChainMember, MemoryQueue, QueryMemory};
use culprit_protocol::collector_fleet::MissingIdentity;

pub(super) fn memory_actor() -> ActivityObservation {
    let mut row = actor();
    row.blocking_status = ActivityBlockingStatus::Unknown;
    let wait = row.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::ExecutionGrant);
    wait.native_type = Some("source-owned-execution-grant-wait".into());
    wait.identified_resources.clear();
    row
}

/// The server has set this much memory aside for the request.
pub(super) fn reserve(row: &mut ActivityObservation, bytes: u64) {
    native_session_context(row, "running", "2020-01-01T07:00:00.1533333");
    let native = row.session_context.as_mut().and_then(|session| session.native.as_deref_mut());
    let Some(SessionNativeContext::Mssql(native)) = native else { panic!("a session of SQL Server") };
    native.request = Some(MssqlRequestExecution {
        transaction_id: None,
        nest_level: None,
        statement_handle: None,
        statement_context: None,
        plan_hash: None,
        plan_handle: None,
        query_memory: Some(vec![QueryMemory {
            queue: Some(MemoryQueue { identity: NativeIdentity::new("synthetic-queue"), is_concluded: false }),
            reserved_bytes: Counter::new(bytes),
        }]),
    });
}

/// One poll, with its rows.
pub(super) type Poll = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>);

pub(super) fn memory_frame(sequence: u64, rows: Vec<ActivityObservation>, complete: bool) -> Poll {
    memory_frame_of(None, sequence, rows, complete)
}

/// A question about the plans has to go to a database in the same role, so the poll has to say it.
fn memory_frame_of(writable: Option<bool>, sequence: u64, rows: Vec<ActivityObservation>, complete: bool) -> Poll {
    qualified_frame("native-activity", writable, sequence, rows, complete)
}

pub(super) fn qualified_frame(
    name: &str,
    writable: Option<bool>,
    sequence: u64,
    rows: Vec<ActivityObservation>,
    complete: bool,
) -> Poll {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, mut input, rows) = super::frame(sequence, rows, complete);
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: source.target.engine(),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("synthetic-logical-database"),
            native: NativeIdentity::new("synthetic-native-member"),
        }),
        epoch: source.observation.activity().unwrap().epoch.clone(),
    };
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    source.source = name.into();
    snapshot.coverage.source = name.into();
    snapshot.database_writable = writable;
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(ordinal, (_, observation))| {
            let row = ExportedRecord::new_in(
                &source,
                &input.capture,
                TelemetryRecord::from(observation.clone()),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            (
                DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &row, ordinal as u32).unwrap(),
                observation,
            )
        })
        .collect();
    (source, input, rows)
}

fn focus(update: &DiagnosticObservationUpdate) -> ActivityRequestFocus {
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::RequestMemory {
        focus,
        ..
    })) = &update.focuses[0].1
    else {
        panic!()
    };
    focus.as_ref().clone()
}

fn grant(focus: &ActivityRequestFocus) -> ExecutionGrantObservation {
    ExecutionGrantObservation {
        source: crate::source_id::CURRENT_REQUEST_MEMORY.into(),
        identity: NativeIdentity::new("native-grant").qualified("request-time", "2020-01-01T00:01:01"),
        observed_at: "2020-01-01T00:02:00Z".into(),
        state: ExecutionGrantState::Waiting,
        request_association: RequestGrantAssociation::GenerationChecked,
        statement_relationship: GrantStatementRelationship::Unresolved,
        request: Some(focus.original.clone()),
        scope: Some(MeasurementScope::Database),
        requested_without_offset: "2020-01-01T00:01:01".into(),
        granted_without_offset: None,
        requested_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        required_kibibytes: Some(Counter::new(64)),
        granted_kibibytes: None,
        used_kibibytes: None,
        maximum_used_kibibytes: None,
        ideal_kibibytes: None,
        wait_ms: Some(Counter::new(40_000)),
        timeout_seconds: Some(Counter::new(25)),
        degree_of_parallelism: None,
        reserved_workers: None,
        used_workers: None,
        maximum_used_workers: None,
        resource: None,
        resource_observation: None,
        workload_group: None,
        workload_group_tempdb: None,
        queue: ExecutionGrantQueue::default(),
        native_properties: Default::default(),
        available_columns: vec![],
        native_null_columns: vec![],
    }
}

fn captured(
    focus: ActivityRequestFocus,
    membership: RequestMemoryMembership,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ExecutionGrantObservation)>) {
    let value = grant(&focus);
    let count = u32::from(membership == RequestMemoryMembership::Observed);
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: value.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: crate::facts::mssql::focused_request_memory(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                observed_from: value.observed_at.clone(),
                observed_until: value.observed_at.clone(),
                records: count,
                sources: vec![StateSourceCoverage::observed(value.source.clone(), count, true)],
            },
            Box::new(ActivityRequestMemoryFocusResult {
                focus,
                observed_from: value.observed_at.clone(),
                observed_until: value.observed_at.clone(),
                source: FocusSourceState::Matched,
                membership,
                subject: (membership == RequestMemoryMembership::Observed).then(|| value.identity.clone()),
                resource: None,
                peers: 0,
                others: None,
            }),
        ),
    };
    let input = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "grant-result".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "20".into(),
            }),
        },
        manifest_sha256: digest(b"sealed grant result").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let rows = references(&source, &input, if count == 0 { vec![] } else { vec![value] });
    (source, input, rows)
}

/// The incident with the grant that its request waited for.
pub(super) fn answered() -> DiagnosticEpisode {
    let observed = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, input, rows) = captured(focus(&observed), RequestMemoryMembership::Observed);
    let records = grant_records(&rows);
    let rows = super::original_rows(&rows, &records);
    let update =
        analyze_diagnostic_own_answer(&source, &input, &rows, &observed.checkpoint, "2020-01-01T01:00:00Z", None, None)
            .unwrap();
    update.checkpoint.episodes[0].clone()
}

/// The rows of the answer name whose plans are asked for. So the question starts from the one about the request, and holds
/// only as long as they say the same.
#[test]
fn the_question_about_plans_starts_from_the_answer_that_names_their_statements() {
    let mut waiting = memory_actor();
    waiting.statement_identity = Some(statement::identity(0));
    let poll = memory_frame_of(Some(true), 1, vec![waiting], true);
    let observed = observe(&poll, None);
    let (source, input, rows) = captured(focus(&observed), RequestMemoryMembership::Observed);
    let with_plan = |byte| {
        let mut grant = rows[0].1.clone();
        grant.native_properties.insert("plan_handle".into(), statement::plan(byte).into());
        grant
    };
    let rows = references(&source, &input, vec![with_plan("01")]);
    let records = grant_records(&rows);
    let answer = super::original_rows(&rows, &records);
    let at = "2020-01-01T01:00:00Z";
    let update = analyze_diagnostic_own_answer(&source, &input, &answer, &observed.checkpoint, at, None, None).unwrap();
    let question = SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions);
    let asked = update.checkpoint.episodes[0].source_read_focus(question).unwrap().unwrap();
    assert_eq!(asked.prerequisite.observation(), Some(&rows[0].0));

    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &poll.0.target.engine());
    let original = ExportedRecord::new_in(&poll.0, &poll.1.capture, poll.2[0].1.clone().into(), engine).unwrap();
    let is_confirmed = |source: &CollectionDescription, record: &TelemetryRecord| {
        let row = DiagnosticOriginalRow { reference: &rows[0].0, record };
        asked.matches_prerequisite_input(&poll.0, &original, source, &[row])
    };
    assert!(is_confirmed(&source, &records[0]));
    assert!(!is_confirmed(&source, &grant_record(&with_plan("03"))), "it runs another plan than the question says");
    let mut about_another = source.clone();
    let SourceObservation::Snapshot {
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedRequestMemoryScope { result })),
        ..
    } = &mut about_another.observation
    else {
        panic!("an answer about query memory")
    };
    result.focus.original.key.session.id = "another-session".into();
    assert!(!is_confirmed(&about_another, &records[0]));
}

fn grant_records(rows: &[(DiagnosticEvidenceRef, ExecutionGrantObservation)]) -> Vec<TelemetryRecord> {
    rows.iter().map(|(_, grant)| grant_record(grant)).collect()
}

fn grant_record(value: &ExecutionGrantObservation) -> TelemetryRecord {
    TelemetryRecord::Operational(crate::Observation::engine_sample(
        value.source.clone(),
        value.key().unwrap(),
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(Box::new(value.clone()))),
    ))
}

#[test]
fn focused_admission_must_check_the_record_around_the_grant_before_interpreting_it() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, capture, rows) = captured(focus(&baseline), RequestMemoryMembership::Observed);
    let (reference, value) = &rows[0];
    let analyze = |record: &TelemetryRecord| {
        super::analyze_capture(
            &source,
            &capture,
            &[DiagnosticOriginalRow { reference, record }],
            Some(&baseline.checkpoint),
            None,
        )
    };
    let mut record = grant_record(value);
    assert!(analyze(&record).is_ok());
    let TelemetryRecord::Operational(envelope) = &mut record else { unreachable!() };
    envelope.key = "different-grant".into();
    assert!(reference.validate_canonical_record(&source, &record).is_err());
    assert!(analyze(&record).is_err());
}

fn references(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    observations: Vec<ExecutionGrantObservation>,
) -> Vec<(DiagnosticEvidenceRef, ExecutionGrantObservation)> {
    let roster = culprit_portable_roster::builtin_roster();
    observations
        .into_iter()
        .enumerate()
        .map(|(ordinal, value)| {
            let row = ExportedRecord::new_in(
                source,
                &input.capture,
                grant_record(&value),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            (DiagnosticEvidenceRef::from_export(source, &input.manifest_sha256, &row, ordinal as u32).unwrap(), value)
        })
        .collect()
}

type Captured = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ExecutionGrantObservation)>);

fn with_peers(original: ActivityRequestFocus, peers: usize) -> Captured {
    with_part_of_them(original, peers, None)
}

fn with_part_of_them(original: ActivityRequestFocus, peers: usize, part: Option<SourcePart>) -> Captured {
    let (mut source, mut input, rows) = captured(original, RequestMemoryMembership::Observed);
    let mut subject = rows[0].1.clone();
    subject.resource = Some(NativeIdentity::new("native-resource").qualified("semaphore", "0"));
    let mut observations = (0..peers)
        .map(|index| {
            let mut peer = subject.clone();
            peer.identity = NativeIdentity::new(format!("grant-peer-{index}"));
            let request = peer.request.as_mut().unwrap();
            request.key.session.id = format!("peer-{index}");
            request.statement_identity = Some(NativeIdentity::new(format!("native-statement-{index}")));
            peer.state = ExecutionGrantState::Granted;
            peer.granted_without_offset = Some("2020-01-01T00:01:01.003".into());
            peer.granted_kibibytes = Some(Counter::new(64));
            peer
        })
        .collect::<Vec<_>>();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedRequestMemoryScope { result })),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    result.resource = subject.resource.clone();
    result.peers = observations.len() as u32;
    observations.push(subject);
    snapshot.records = observations.len() as u32;
    snapshot.sources[0] = StateSourceCoverage::observed(source.source.clone(), snapshot.records, true).with_part(part);
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    let rows = references(&source, &input, observations);
    (source, input, rows)
}

#[test]
fn a_typed_execution_grant_wait_creates_a_question_without_parsing_native_wait_names_or_request_age() {
    let baseline = memory_frame(1, vec![memory_actor()], false);
    let observed = observe(&baseline, None);
    assert_eq!(observed.checkpoint.episodes.len(), 1);
    assert!(matches!(
        observed.checkpoint.episodes[0].signal,
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }))
    ));
    assert_eq!(focus(&observed).original, baseline.2[0].1);
    let mut unclassified = memory_actor();
    let wait = unclassified.wait.as_mut().unwrap();
    wait.class = None;
    wait.native_type = Some("RESOURCE_SEMAPHORE".into());
    assert!(observe(&memory_frame(1, vec![unclassified], true), None).checkpoint.episodes.is_empty());
}

#[test]
fn an_exact_waiting_or_granted_point_explains_the_original_request_without_claiming_recovery_or_an_owner() {
    let roster = culprit_portable_roster::builtin_roster();
    let observed = observe(&memory_frame(1, vec![memory_actor()], true), None);
    for granted in [false, true] {
        let (source, input, mut rows) = captured(focus(&observed), RequestMemoryMembership::Observed);
        if granted {
            // This is a separately attested later native state, not a reason inferred for the prior wait.
            rows[0].1.state = ExecutionGrantState::Granted;
            rows[0].1.granted_without_offset = Some("2020-01-01T00:01:02".into());
            let exported = ExportedRecord::new_in(
                &source,
                &input.capture,
                grant_record(&rows[0].1),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            rows[0].0 = DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, 0).unwrap();
        }
        let records = grant_records(&rows);
        let native = super::original_rows(&rows, &records);
        let update = analyze_diagnostic_own_answer(
            &source,
            &input,
            &native,
            &observed.checkpoint,
            "2020-01-01T01:00:00Z",
            None,
            None,
        )
        .unwrap();
        let episode = &update.revisions[0].episode;
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
        assert_eq!(episode.first, observed.checkpoint.episodes[0].first);
        assert_eq!(episode.latest, observed.checkpoint.episodes[0].latest);
        assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Analyzed);
        assert!(matches!(
            episode.report,
            Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory { .. })))
        ));
        assert!(episode.recovery.is_none());
        assert!(update.revisions[0].inputs.contains(&focus(&observed).parent));
    }
}

#[test]
fn no_matching_or_unverified_grant_never_proves_the_original_request_disappeared() {
    let observed = observe(&memory_frame(1, vec![memory_actor()], true), None);
    for (membership, issue) in [
        (RequestMemoryMembership::NotObserved, DiagnosticAnalysisIssue::NativeContextGone),
        (RequestMemoryMembership::Unverified, DiagnosticAnalysisIssue::EvidenceUnavailable),
    ] {
        let (source, input, _) = captured(focus(&observed), membership);
        let update = analyze_diagnostic_own_answer(
            &source,
            &input,
            &[],
            &observed.checkpoint,
            "2020-01-01T01:00:00Z",
            None,
            None,
        )
        .unwrap();
        let episode = &update.revisions[0].episode;
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
        assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
        assert_eq!(episode.issue, Some(issue));
        assert!(episode.recovery.is_none() && episode.report.is_none());
    }
}

#[test]
fn the_original_subject_is_found_by_native_identity_and_every_peer_receipt_enters_history() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, input, rows) = with_peers(focus(&baseline), 199);
    let records = grant_records(&rows);
    let native = super::original_rows(&rows, &records);
    let update = analyze_diagnostic_own_answer(
        &source,
        &input,
        &native,
        &baseline.checkpoint,
        "2020-01-01T01:00:00Z",
        None,
        None,
    )
    .unwrap();
    let revision = &update.revisions[0];
    let DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory {
        observation,
        peers,
        ..
    })) = revision.episode.report.as_ref().unwrap()
    else {
        panic!()
    };
    assert_eq!(*observation, rows.last().unwrap().0, "the first row is a peer, not a representative original");
    assert_eq!(peers.len(), 199);
    assert!(
        revision.episode.report.as_ref().unwrap().references().all(|reference| revision.inputs.contains(reference))
    );
    assert!(revision.inputs.len() <= MAX_DIAGNOSTIC_INPUTS);
    assert!(revision.is_valid());
    let described = |peers| serde_json::to_vec(&with_peers(focus(&baseline), peers).0).unwrap().len();
    assert!(described(199) < described(1) + 16, "a long queue has room in the file that describes its capture");
    assert_eq!(revision.episode.lifecycle, baseline.checkpoint.episodes[0].lifecycle);
    assert_eq!(revision.episode.latest, baseline.checkpoint.episodes[0].latest);
}

/// The server had more requests in the queue than one read describes.
#[test]
fn an_answer_about_a_part_of_a_long_queue_names_everybody_whom_it_read() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    for of in [SourcePart::Costliest, SourcePart::CostliestOfMore] {
        let part = of(CostliestPart { read: 200, of: 5_000 });
        let (source, input, rows) = with_part_of_them(focus(&baseline), 199, Some(part));
        let records = grant_records(&rows);
        let native = super::original_rows(&rows, &records);
        let update = analyze_diagnostic_own_answer(
            &source,
            &input,
            &native,
            &baseline.checkpoint,
            "2020-01-01T01:00:00Z",
            None,
            None,
        )
        .unwrap();
        let episode = &update.revisions[0].episode;
        assert_eq!((episode.analysis, episode.issue.as_ref()), (DiagnosticAnalysisStatus::Analyzed, None));
        let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory {
            peers, ..
        }))) = &episode.report
        else {
            panic!("the memory report")
        };
        assert_eq!(peers.len(), 199);
        assert!(update.revisions[0].is_valid());
    }
}

#[test]
fn a_larger_plugin_roster_preserves_raw_evidence_and_records_explicit_analysis_budget_exhaustion() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, input, rows) = with_peers(focus(&baseline), MAX_DIAGNOSTIC_INPUTS);
    let raw = rows.clone();
    let records = grant_records(&rows);
    let native = super::original_rows(&rows, &records);
    let update = analyze_diagnostic_own_answer(
        &source,
        &input,
        &native,
        &baseline.checkpoint,
        "2020-01-01T01:00:00Z",
        None,
        None,
    )
    .unwrap();
    let revision = &update.revisions[0];
    assert_eq!(revision.episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(revision.episode.issue, Some(DiagnosticAnalysisIssue::BudgetExhausted));
    assert!(revision.episode.report.is_none());
    assert_eq!(rows, raw);
    assert!(revision.is_valid());
    assert_eq!(revision.episode.first, baseline.checkpoint.episodes[0].first);
}

#[test]
fn restored_grant_peers_keep_their_own_receipt_and_original_metrics_in_any_order() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, _, rows) = with_peers(focus(&baseline), 2);
    let report = DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory {
        observation: rows[2].0.clone(),
        peers: vec![rows[0].0.clone(), rows[1].0.clone()],
        statements: Vec::new(),
    }));
    let records = grant_records(&rows);
    let mut reversed = super::original_rows(&rows, &records);
    reversed.reverse();
    assert!(source.has_rows_of(&report, &reversed, None));
    let mut changed = rows[0].1.clone();
    changed.wait_ms = Some(Counter::new(10_000));
    assert!(changed.is_valid());
    assert_eq!(changed.key().unwrap(), rows[0].1.key().unwrap());
    for (first, second) in [(&rows[1].1, &rows[0].1), (&changed, &rows[1].1)] {
        let replaced = [grant_record(first), grant_record(second), grant_record(&rows[2].1)];
        assert!(!source.has_rows_of(&report, &super::original_rows(&rows, &replaced), None));
    }
}

#[test]
fn focused_grant_receipts_cannot_claim_a_position_outside_their_read() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, input, mut rows) = with_peers(focus(&baseline), 1);
    rows[0].0.row_ordinal = rows.len() as u32;
    assert!(rows[0].0.is_valid());
    let detached = DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::RequestMemory {
        observation: rows[1].0.clone(),
        peers: vec![rows[0].0.clone()],
        statements: Vec::new(),
    }));
    assert!(!detached.is_valid());
    let records = grant_records(&rows);
    let native = super::original_rows(&rows, &records);
    assert!(
        analyze_diagnostic_own_answer(
            &source,
            &input,
            &native,
            &baseline.checkpoint,
            "2020-01-01T01:00:00Z",
            None,
            None
        )
        .is_err()
    );
}

#[test]
fn peer_only_missing_duplicate_foreign_clock_source_or_resource_cannot_close_a_focused_input() {
    let baseline = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, _, rows) = with_peers(focus(&baseline), 1);
    let (_, result) = source.focused_request_memory_result().unwrap();
    assert!(result.matches_observations(rows.iter().map(|(_, row)| row)));
    assert!(!result.matches_observations([&rows[0].1]));
    assert!(!result.matches_observations([&rows[1].1]));
    assert!(!result.matches_observations([&rows[0].1, &rows[0].1, &rows[1].1]));
    for mismatch in ["resource", "clock", "source", "database", "generation", "token"] {
        let mut peer = rows[0].1.clone();
        match mismatch {
            "resource" => peer.resource = Some(NativeIdentity::new("other-resource")),
            "clock" => peer.observed_at = "2020-01-01T00:02:01Z".into(),
            "source" => peer.source = "other-native-source".into(),
            "database" => peer.request.as_mut().unwrap().database = Some("other-database".into()),
            "generation" => {
                peer.request_association = RequestGrantAssociation::ChangedRequest;
                peer.request = None;
                peer.scope = None;
            }
            "token" => peer.request.as_mut().unwrap().statement_identity = None,
            _ => unreachable!(),
        }
        assert!(peer.is_valid(), "{mismatch}");
        assert!(!result.matches_observations([&peer, &rows[1].1]), "{mismatch}");
    }
}

#[test]
fn a_restored_episode_can_reconstruct_its_exact_middle_parent() {
    let first = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let middle = memory_frame(2, vec![memory_actor()], false);
    let second = observe(&middle, Some(&first.checkpoint));
    let third = observe(&memory_frame(3, vec![memory_actor()], true), Some(&second.checkpoint));
    let restored: DiagnosticCheckpoint =
        serde_json::from_slice(&serde_json::to_vec(&third.checkpoint).unwrap()).unwrap();
    let episode = &restored.episodes[0];
    assert_eq!(episode.latest, third.checkpoint.episodes[0].latest);
    let DiagnosticFocusPlan::Ready(question) = episode.plan_focus(&middle.0, &middle.2[0].1, &middle.2[0].0).unwrap()
    else {
        panic!()
    };
    assert_eq!(question.activity_participant().unwrap().parent, middle.2[0].0);
    let (source, input, _) =
        captured(question.activity_participant().unwrap().clone(), RequestMemoryMembership::NotObserved);
    let update =
        analyze_diagnostic_own_answer(&source, &input, &[], &restored, "2020-01-01T01:00:00Z", None, None).unwrap();
    assert_eq!(update.revisions[0].episode.id, episode.id);
    assert!(update.revisions[0].episode.recovery.is_none());
}

#[test]
fn a_grant_with_another_generation_or_statement_cannot_bind_even_with_the_same_session_request_numbers() {
    let roster = culprit_portable_roster::builtin_roster();
    let observed = observe(&memory_frame(1, vec![memory_actor()], true), None);
    let (source, input, rows) = captured(focus(&observed), RequestMemoryMembership::Observed);
    let (_, result) = source.focused_request_memory_result().unwrap();
    for changed in ["session", "request", "statement", "database", "scope", "clock"] {
        let mut value = rows[0].1.clone();
        match changed {
            "session" => value.request.as_mut().unwrap().key.session.generation = "recycled".into(),
            "request" => {
                value.request.as_mut().unwrap().key.request.as_mut().unwrap().generation = "new-request".into()
            }
            "statement" => {
                value.request.as_mut().unwrap().statement_identity = Some(NativeIdentity::new("another-statement"))
            }
            "database" => value.request.as_mut().unwrap().database = Some("foreign-database".into()),
            "scope" => {
                value.request_association = RequestGrantAssociation::InsufficientEvidence;
                value.request = None;
                value.scope = None;
            }
            "clock" => value.observed_at = "2020-01-01T00:03:00Z".into(),
            _ => unreachable!(),
        }
        assert!(!result.accepts_observation(&value), "{changed}");
        assert!(
            ExportedRecord::new_in(
                &source,
                &input.capture,
                TelemetryRecord::Operational(crate::Observation::engine_sample(
                    value.source.clone(),
                    value.key().unwrap(),
                    crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(Box::new(value)))
                )),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err()
        );
    }
    let mut unknown_label = rows[0].1.clone();
    unknown_label.request.as_mut().unwrap().database = None;
    assert!(
        result.accepts_observation(&unknown_label),
        "the native request-database scope remains usable without a display label"
    );
    assert!(
        ExportedRecord::new_in(
            &source,
            &input.capture,
            TelemetryRecord::Operational(crate::Observation::engine_sample(
                unknown_label.source.clone(),
                unknown_label.key().unwrap(),
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(Box::new(unknown_label)))
            )),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
}

#[test]
fn a_logical_target_without_a_native_member_cannot_authorize_a_memory_followup() {
    let unqualified = super::frame(1, vec![memory_actor()], true);
    let update = observe(&unqualified, None);
    assert!(update.focuses.is_empty());
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Member }));
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert!(matches!(
        episode.plan_focus(&unqualified.0, &unqualified.2[0].1, &unqualified.2[0].0).unwrap(),
        DiagnosticFocusPlan::NotRequired
    ));
    let pending = DiagnosticEpisode::start(
        episode.scope.clone(),
        episode.signal.clone(),
        episode.first_seen_at.clone(),
        episode.first.clone(),
    )
    .unwrap();
    assert!(matches!(
        pending.plan_focus(&unqualified.0, &unqualified.2[0].1, &unqualified.2[0].0).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
            part: MissingIdentity::Member
        })
    ));
}

#[test]
fn memory_and_compilation_waits_still_need_the_statement_that_asked() {
    for class in [ActivityWaitClass::ExecutionGrant, ActivityWaitClass::CompilationAdmission] {
        let mut row = memory_actor();
        row.statement_identity = None;
        row.wait.as_mut().unwrap().class = Some(class);
        let observed = observe(&memory_frame(1, vec![row], true), None);
        assert!(observed.focuses.is_empty(), "{class:?}");
        let [episode] = observed.checkpoint.episodes.as_slice() else { panic!("one wait") };
        assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved, "{class:?}");
        assert_eq!(
            episode.issue,
            Some(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement }),
            "{class:?}"
        );
    }
}

/// Whoever has much of the memory waits for nothing, and those who wait have often ended before anybody asks.
#[test]
fn an_incident_about_memory_knows_what_those_ran_who_had_it_and_who_awaited_it() {
    let mut rows = resource_waiters(ActivityWaitClass::ExecutionGrant, 60, 3, 1_000);
    for (row, statement) in rows.iter_mut().zip(["report", "import", "report"]) {
        row.statement_identity = Some(NativeIdentity::new(statement));
    }
    let mut holder = memory_actor();
    reserve(&mut holder, 8_589_934_592);
    holder.key.session.id = "70".into();
    holder.statement_identity = Some(NativeIdentity::new("rebuild"));
    holder.wait = None;
    rows.push(holder);
    let [poll, later] = [1, 3].map(|minute| memory_frame(minute, rows.clone(), true));
    let opened = observe(&poll, None).checkpoint;
    let question = |checkpoint: &DiagnosticCheckpoint, poll: &Poll| {
        let [episode] = checkpoint.episodes.as_slice() else { panic!("one shortage, one incident") };
        let rows = poll.2.iter().map(|(reference, row)| (reference, row));
        let all = ActivityFrameEvidence::from_capture(&poll.0, &poll.1, rows).unwrap();
        let DiagnosticFocusPlan::Ready(question) =
            episode.plan_from_poll(&episode.primary_questions()[0], &all).unwrap()
        else {
            panic!("it still asks about the memory")
        };
        assert!(question.is_valid());
        let selection = question.activity_selection().unwrap();
        assert_eq!(DiagnosticFocus::from_selection(&selection).as_ref(), Some(&*question));
        let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::RequestMemory { focus, others })) =
            *question
        else {
            panic!("a question about memory")
        };
        (*focus, others)
    };
    let (focus, asked) = question(&opened, &poll);
    let asked = asked.expect("nobody knows their statements yet");
    let others = asked.members.iter().map(|one| one.key.session.id.as_str()).collect::<Vec<_>>();
    assert_eq!(others, ["70", "61"], "who has the memory comes first, and the third runs the same as the first");

    let text = DefinitionPayload::from_redacted_text("SELECT orders".into());
    let own = ChainMember::of(&focus.original);
    let said = std::iter::once(&own).chain(&asked.members);
    let said = said.map(|one| ChainAnswer { statement: text.clone(), ..ChainAnswer::about(one) }).collect();
    let (mut source, input, _) = captured(focus.clone(), RequestMemoryMembership::NotObserved);
    let SourceObservation::Snapshot {
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedRequestMemoryScope { result })),
        ..
    } = &mut source.observation
    else {
        panic!("a read about memory")
    };
    result.others = Some(focus.take_answers(&asked, said, vec![]));
    let update =
        analyze_diagnostic_own_answer(&source, &input, &[], &opened, "2020-01-01T01:00:00Z", None, None).unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!((episode.answers.len(), episode.report.is_none()), (1, true));
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved, "nobody has seen the grants");
    let still_short = observe(&later, Some(&update.checkpoint)).checkpoint;
    assert_eq!(question(&still_short, &later).1, None, "it asks about the grants again, but not about the texts");
}
