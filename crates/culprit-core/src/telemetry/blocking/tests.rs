use super::super::activity_frame::tests as frames;
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::{
    ActivityBlockingFocusResult, ActivityEvidence, ActivityFrameEvidence, ActivityObservation, ActivityRequestFocus,
    CollectionDescription,
};
use crate::telemetry::{
    ActivityCaptureHeader, ActivityFrameRow, ActivityWait, CollectionRequest, CollectionSelection,
    DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticActivityRow, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticSignal, ExportedRecord, SourceObservation, analyze_diagnostic_blocking, observe_diagnostic_activity,
};
use culprit_model::identity::BlockingRequestState;
use culprit_model::plan::{DefinitionPayload, digest};
use culprit_model::{
    ActivityScopeBasis,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    StateSourceCoverage,
};
use culprit_model::{ErrorCode, MeasurementScope};
use culprit_mssql::activity::session_context::MssqlSessionTransaction;
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityPopulation, DiagnosticAnalysisStatus, DiagnosticLifecycle,
    TransactionWaitOwner,
    activity::ActivityCounters,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use culprit_protocol::{ActivitySnapshotDescription, SourcePartition};
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticCaptureRef, DiagnosticEvidenceRef};
use culprit_protocol::{
    MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS,
    activity::{
        AnswerPart, AskedChain, BlockingClosureDescription, BlockingClosureStatus, ChainAnswer, ChainAnswers,
        ChainMember, EndedRequest, HeldLock, HeldLockMode, LockTaker, MAX_BLOCKING_DEPTH, MissingPart, MissingReason,
    },
    derived_diagnosis::participants::DerivedUnproven,
    diagnostic_revision::AnsweredPart,
};

mod maintenance;
mod one_request;

pub(crate) fn fixture(
    qualified_parent: bool,
) -> (CollectionDescription, ActivityBlockingFocusResult, Vec<ActivityObservation>) {
    fixture_from(qualified_parent, frames::source(1), frames::request)
}

fn fixture_from(
    qualified_parent: bool,
    mut original_source: CollectionDescription,
    request: fn(&str) -> ActivityObservation,
) -> (CollectionDescription, ActivityBlockingFocusResult, Vec<ActivityObservation>) {
    let mut waiter = request("42");
    waiter.statement_identity = Some(NativeIdentity::new("original-statement"));
    waiter.waiting_on_lock = Some(true);
    waiter.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("Lock: relation".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1000)),
        owners: vec![],
        resources: None,
    });
    let partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: original_source.target.engine(),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-lineage"),
            native: NativeIdentity::new("native-member"),
        }),
        epoch: Some("original-native-epoch".into()),
    };
    if qualified_parent {
        original_source.partition = partition.clone();
    }
    let reference = frames::references(&original_source, std::slice::from_ref(&waiter)).remove(0);
    let original = original_source.observation.activity().unwrap();
    let focus = ActivityRequestFocus {
        parent: reference,
        target: original_source.target.clone(),
        partition: original_source.partition.clone(),
        database_writable: original.database_writable,
        source: original_source.source.clone(),
        epoch: original.epoch.clone(),
        original_observed_at: original.at.clone(),
        statement_identity: waiter.statement_identity.clone(),
        original: waiter.clone(),
    };
    assert!(focus.is_blocking_focus());
    let mut owner = request("43");
    owner.key.request = None;
    owner.key.transaction = Some("native-transaction-start".into());
    owner.idle = true;
    owner.state = "idle in transaction".into();
    owner.open_transactions = Some(1);
    owner.elapsed_ms = None;
    owner.request_counters = None;
    owner.scope = ActivityScopeBasis::SessionDatabase;
    waiter.wait.as_mut().unwrap().owners = vec![
        ActivityWaitOwner::Session { id: "43".into(), generation: Some(owner.key.session.generation.clone()) },
        ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared },
    ];
    let rows = vec![waiter, owner];
    let result = ActivityBlockingFocusResult {
        chain: Default::default(),
        focus,
        binding: if qualified_parent {
            FocusedRequestBinding::Matched
        } else {
            FocusedRequestBinding::UnverifiedOriginalScope
        },
        membership: FocusedRequestMembership::Observed,
        request_end: BlockingRequestState::SameStatement,
        closure: BlockingClosureDescription {
            status: BlockingClosureStatus::Observed,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants: MAX_BLOCKING_PARTICIPANTS,
            missing: None,
        },
    };
    let source = CollectionDescription {
        target: original_source.target,
        partition,
        source: "focused-blocking".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_blocking(
            ActivitySnapshotDescription {
                epoch: Some("original-native-epoch".into()),
                database_writable: Some(true),
                observed_from: "2026-11-13T11:00:00Z".into(),
                observed_until: "2026-11-13T11:00:00.2Z".into(),
                at: "2026-11-13T11:00:00.1Z".into(),
                scope: MeasurementScope::Database,
                population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
                native_rows: rows.len() as u32,
                counted: Default::default(),
                observations: rows.len() as u32,
                coverage: StateSourceCoverage::observed("focused-blocking".into(), rows.len() as u32, false),
            },
            Box::new(result.clone()),
            None,
        ),
    };
    assert!(source.partition_is_consistent());
    (source, result, rows)
}

fn borrowed(rows: &[ActivityObservation]) -> Vec<ActivityFrameRow<'_>> {
    rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect()
}

#[test]
fn qualified_native_frame_preserves_every_owner_and_unresolved_prepared_transaction() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, result, rows) = fixture(true);
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    assert!(frame.accepts_focused_blocking(&result));
    let edges = ActivityEvidence::blocking_observations_for_engine(&rows, &source.target.engine()).unwrap();
    assert_eq!(edges.len(), 2);
    assert!(edges.iter().any(|edge| edge.owner_observed));
    assert!(edges.iter().any(|edge| !edge.owner_observed && matches!(&edge.owner, ActivityWaitOwner::Transaction { native_id, owner: TransactionWaitOwner::Prepared } if native_id == "0")));
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(Box::new(result.focus.clone())),
        budget: CollectionBudget::default(),
    };
    assert!(source.matches_request(&request).is_ok());
    let mut bounded = request.clone();
    bounded.budget.max_snapshot_rows = 1;
    let mut foreign_focus = result.focus.clone();
    foreign_focus.parent.manifest_sha256 = digest(b"foreign admitted original").into();
    let foreign = CollectionRequest {
        selection: CollectionSelection::focused_blocking(Box::new(foreign_focus)),
        ..bounded.clone()
    };
    let unrequested = CollectionRequest { selection: CollectionSelection::plain_activity(), ..request };
    let mut rules = std::collections::BTreeSet::new();
    for (request, expected) in [
        (foreign, "telemetry.request.focused_blocking_focus_matches"),
        (bounded, "telemetry.request.focused_blocking_observation_limit"),
        (unrequested, "telemetry.request.history_request_bounds"),
    ] {
        let refusal = source.matches_request(&request).unwrap_err();
        let name = refusal.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(name, expected);
        assert!(rules.insert(name.to_owned()), "{name}");
    }
    for row in &rows {
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "captured-blocking".into(), revision: None },
                row.clone().into(),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_ok()
        );
    }
}

#[test]
fn a_changed_waiter_statement_cannot_become_a_focused_activity_frame() {
    let (source, result, mut rows) = fixture(true);
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "captured-blocking".into(), revision: None };
    let export = |row: &ActivityObservation| {
        ExportedRecord::new_in(
            &source,
            &capture,
            row.clone().into(),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
    };
    assert!(export(&rows[0]).is_ok());
    assert!(ActivityFrameEvidence::census(&source, &rows, true).unwrap().accepts_focused_blocking(&result));
    rows[0].statement_identity = Some(NativeIdentity::new("other-statement"));
    assert!(rows[0].is_valid());
    assert!(!result.accepts_row(&rows[0]));
    let refusal = export(&rows[0]).unwrap_err();
    assert_eq!(refusal.diagnostic().unwrap().locator_in_test(), Some("telemetry.export.focused_blocking_row_matches"));
    assert!(ActivityFrameEvidence::census(&source, &rows, true).is_err());
    assert!(ActivityFrameEvidence::new(&source, &borrowed(&rows[..1]), false).is_err());
    assert!(ActivityFrameEvidence::live_census(&source, &rows, true).is_err());
}

#[test]
fn the_same_activity_rows_cannot_authenticate_another_final_request_guard() {
    let (source, _, rows) = fixture(true);
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    assert!(source.accepts_blocking_frame(&frame));

    let mut changed = source.clone();
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut changed.observation
    else {
        unreachable!()
    };
    result.request_end = BlockingRequestState::Changed;
    let other = ActivityFrameEvidence::new(&changed, &borrowed(&rows), true).unwrap();
    assert!(changed.accepts_blocking_frame(&other));
    assert!(!changed.accepts_blocking_frame(&frame));
    assert!(!source.accepts_blocking_frame(&other));
}

#[test]
fn a_frame_with_a_recorded_lock_names_only_the_observed_session_as_owner() {
    let (source, result, mut rows) = fixture(true);
    let lock = crate::blocking::LockWait {
        session: rows[0].key.session.id.clone(),
        object: Some("orders".into()),
        ..Default::default()
    };
    rows[0].wait.as_mut().unwrap().resources = Some(vec![lock]);
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    let edges = ActivityEvidence::blocking_for_frame(&frame);
    let named =
        edges.iter().filter_map(|edge| edge.identified_owner_of(&result.focus.original.key)).collect::<Vec<_>>();
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].session().as_ref(), Some(&rows[1].key.session));

    rows[0].wait.as_mut().unwrap().owners.truncate(1);
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    assert!(frame.accepts_focused_blocking(&result));
}

#[test]
fn current_native_authority_does_not_upgrade_the_original_target_namespace() {
    let (source, result, rows) = fixture(false);
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    assert!(frame.accepts_focused_blocking(&result));
    assert_eq!(result.focus.partition, SourcePartition::Target);
    assert_eq!(result.binding, FocusedRequestBinding::UnverifiedOriginalScope);
    let mut changed = source.clone();
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut changed.observation
    else {
        unreachable!()
    };
    result.binding = FocusedRequestBinding::Matched;
    assert!(!changed.partition_is_consistent());
}

#[test]
fn unrelated_actors_missing_waiters_and_statement_changes_cannot_become_a_complete_closure() {
    let (source, result, mut rows) = fixture(true);
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows[1..]), false).unwrap();
    assert!(
        frame.accepts_focused_blocking(&result),
        "warehouse omissions preserve the original header, not a healthy empty graph"
    );
    let mut unrelated = source.clone();
    rows.push(frames::request("44"));
    let SourceObservation::Activity { snapshot, .. } = &mut unrelated.observation else { unreachable!() };
    snapshot.native_rows += 1;
    snapshot.observations += 1;
    snapshot.coverage.records += 1;
    let frame = ActivityFrameEvidence::new(&unrelated, &borrowed(&rows), true).unwrap();
    assert!(!frame.accepts_focused_blocking(&result));
    rows[0].statement_identity = Some(NativeIdentity::new("another-statement"));
    assert!(!result.accepts_row(&rows[0]));
}

#[test]
fn role_member_epoch_and_source_bounds_are_not_repaired_by_a_current_frame() {
    let (source, _, rows) = fixture(true);
    for field in ["role", "member", "epoch", "clock", "coverage"] {
        let mut changed = source.clone();
        match field {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition else {
                    unreachable!()
                };
                member.native.id = "other-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { unreachable!() };
                *epoch = Some("new-process".into());
            }
            _ => {
                let SourceObservation::Activity { snapshot, .. } = &mut changed.observation else { unreachable!() };
                match field {
                    "role" => snapshot.database_writable = Some(false),
                    "clock" => snapshot.observed_from = "2026-11-13T09:00:00Z".into(),
                    _ => snapshot.coverage.complete_scope = true,
                }
            }
        }
        assert!(ActivityFrameEvidence::new(&changed, &borrowed(&rows), true).is_err(), "{field}");
    }
}

#[test]
fn final_request_disappearance_preserves_the_observed_frame_without_claiming_incident_recovery() {
    let (mut source, _, rows) = fixture(true);
    for state in [BlockingRequestState::Changed, BlockingRequestState::Missing] {
        let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
            &mut source.observation
        else {
            unreachable!()
        };
        result.request_end = state;
        let result = result.as_ref().clone();
        let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
        assert!(frame.accepts_focused_blocking(&result));
        assert_eq!(result.membership, FocusedRequestMembership::Observed);
        assert_eq!(
            ActivityEvidence::blocking_observations_for_engine(&rows, &source.target.engine()).unwrap().len(),
            2
        );
    }
}

fn original_checkpoint(focus: &ActivityRequestFocus) -> (CollectionDescription, DiagnosticCheckpoint) {
    let mut original = frames::source(1);
    original.partition = focus.partition.clone();
    let scope = original.diagnostic_scope().unwrap();
    assert!(focus.matches_parent(&original, &focus.original, &focus.parent));
    let episode = DiagnosticEpisode::start(
        scope,
        DiagnosticSignal::LockWait { key: focus.original.key.clone(), head: None },
        culprit_model::UtcInstant::parse(&focus.original_observed_at).unwrap(),
        focus.parent.clone(),
    )
    .unwrap();
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: original.target.clone(),
        input: focus.parent.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode],
    };
    assert!(checkpoint.is_valid());
    (original, checkpoint)
}

#[test]
fn native_lock_wait_without_a_duration_plans_one_question_and_a_timed_symptom_does_not_duplicate_it() {
    let (_, result, _) = fixture(true);
    let mut source = frames::source(1);
    source.partition = result.focus.partition;
    for duration in [None, Some(culprit_model::Counter::new(40_000))] {
        let mut row = result.focus.original.clone();
        row.elapsed_ms = Some(culprit_model::Counter::new(40_000));
        row.blocking_status = ActivityBlockingStatus::Unknown;
        row.wait.as_mut().unwrap().elapsed_ms = duration;
        let refs = frames::references(&source, std::slice::from_ref(&row));
        let poll = |source: &CollectionDescription, reference: &DiagnosticEvidenceRef, before| {
            let rows = [DiagnosticActivityRow { reference, observation: &row }];
            let (capture, policy) = (reference.capture_ref(), ActivityPolicy::default());
            observe_diagnostic_activity(source, &capture, &rows, before, &policy, "2026-11-13T10:00:02Z").unwrap()
        };
        // Without a duration it takes two polls in a row to know that the request still waits.
        let before = duration.is_none().then(|| {
            let mut earlier = source.clone();
            let SourceObservation::Activity { snapshot, .. } = &mut earlier.observation else { panic!() };
            for time in [&mut snapshot.observed_from, &mut snapshot.observed_until, &mut snapshot.at] {
                *time = "2026-11-13T09:59:45Z".into();
            }
            let first = poll(&earlier, &current_references(&earlier, std::slice::from_ref(&row))[0], None);
            assert!(first.checkpoint.episodes.is_empty() && first.focuses.is_empty());
            first.checkpoint
        });
        let update = poll(&source, &refs[0], before.as_ref());
        let native = update
            .checkpoint
            .episodes
            .iter()
            .find(|episode| matches!(episode.signal, DiagnosticSignal::LockWait { .. }))
            .unwrap();
        assert_eq!(update.focuses.len(), 1, "native and timed symptoms must not open duplicate native questions");
        assert_eq!(update.focuses[0].0, native.id);
        let DiagnosticFocus::Blocking { focus, .. } = &update.focuses[0].1 else { panic!("native blocking question") };
        assert!(focus.matches_parent(&source, &row, &refs[0]));
        let timed = update
            .checkpoint
            .episodes
            .iter()
            .filter(|episode| {
                matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::Blocked, .. })
            })
            .count();
        assert_eq!(timed, 0, "the incident of the wait already says how long it lasts");
    }
}

fn current_references(source: &CollectionDescription, rows: &[ActivityObservation]) -> Vec<DiagnosticEvidenceRef> {
    references_of("later-focused-blocking-native-read", "2", source, rows)
}

fn capture_of(read: &str, sequence: &str) -> CaptureIdentity {
    CaptureIdentity {
        observation_id: read.into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"controlled blocking reader outbox"),
            owner_epoch: "1".into(),
            sequence: sequence.into(),
        }),
    }
}

fn references_of(
    read: &str,
    sequence: &str,
    source: &CollectionDescription,
    rows: &[ActivityObservation],
) -> Vec<DiagnosticEvidenceRef> {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = capture_of(read, sequence);
    rows.iter()
        .enumerate()
        .map(|(ordinal, row)| {
            let exported = ExportedRecord::new_in(
                source,
                &capture,
                row.clone().into(),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            DiagnosticEvidenceRef::from_export(
                source,
                &digest(b"later-focused-blocking-manifest"),
                &exported,
                ordinal as u32,
            )
            .unwrap()
        })
        .collect()
}

#[test]
fn a_genuinely_qualified_original_plans_one_question_and_retains_every_explanation_receipt() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, result, mut rows) = fixture(true);
    rows[0].wait.as_mut().unwrap().owners.retain(|owner| matches!(owner, ActivityWaitOwner::Session { .. }));
    let (original, checkpoint) = original_checkpoint(&result.focus);
    let planned = checkpoint.episodes[0].plan_focus(&original, &result.focus.original, &result.focus.parent).unwrap();
    let DiagnosticFocusPlan::Ready(question) = planned else {
        panic!("qualified original asks a native lock question")
    };
    assert_eq!(
        *question,
        DiagnosticFocus::Blocking { focus: Box::new(result.focus.clone()), chain: AskedChain::none() }
    );
    assert_eq!(DiagnosticFocus::from_selection(&question.activity_selection().unwrap()), Some(*question));

    let references = current_references(&source, &rows);
    let observed = rows
        .iter()
        .zip(&references)
        .map(|(observation, reference)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let update = analyze_diagnostic_blocking(
        &source,
        &references[0].capture_ref(),
        &observed,
        &checkpoint,
        "2026-11-13T11:00:01Z",
        None,
    )
    .unwrap();
    assert_eq!(update.revisions.len(), 1);
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert!(episode.recovery.is_none());
    assert_eq!(episode.first, result.focus.parent);
    let report = episode.report.as_ref().unwrap();
    assert!(episode.matches_blocking_input(&source, references.iter().zip(&rows)));
    assert!(episode.matches_blocking_input(&source, references.iter().zip(&rows).rev()));
    let mut repeated = report.clone();
    let crate::telemetry::DiagnosticReport::Blocking { participants, .. } = &mut repeated else { panic!() };
    participants.push(participants[0].clone());
    assert!(!repeated.is_valid());
    let mut substituted = episode.clone();
    substituted.report = Some(repeated);
    assert!(!substituted.matches_blocking_input(&source, references.iter().zip(&rows)));
    assert_eq!(report.references().count(), 2);
    assert!(update.revisions[0].inputs.contains(&result.focus.parent));
    assert!(references.iter().all(|reference| update.revisions[0].inputs.contains(reference)));
    assert!(
        episode.report_matches_observation(
            &source,
            &ExportedRecord::new_in(
                &source,
                &references[0].capture,
                rows[0].clone().into(),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .unwrap()
        )
    );
}

#[test]
fn unverified_original_scope_never_becomes_a_matched_incident_through_later_current_owner_authority() {
    let (source, result, rows) = fixture(false);
    let (original, checkpoint) = original_checkpoint(&result.focus);
    assert!(matches!(
        checkpoint.episodes[0].plan_focus(&original, &result.focus.original, &result.focus.parent).unwrap(),
        DiagnosticFocusPlan::Ready(_)
    ));
    let references = current_references(&source, &rows);
    let observed = rows
        .iter()
        .zip(&references)
        .map(|(observation, reference)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let update = analyze_diagnostic_blocking(
        &source,
        &references[0].capture_ref(),
        &observed,
        &checkpoint,
        "2026-11-13T11:00:01Z",
        None,
    )
    .unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.scope, checkpoint.episodes[0].scope);
    assert_eq!(episode.first, result.focus.parent);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert!(episode.report.is_none() && episode.recovery.is_none());
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(
        update.checkpoint.episodes.len(),
        1,
        "no automatic current-frame rebaseline creates a matched replacement"
    );
}

#[test]
fn final_disappearance_and_unknown_owners_preserve_owed_history_without_recovery_or_borrowed_context() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, focus_result, rows) = fixture(true);
    let (_, checkpoint) = original_checkpoint(&focus_result.focus);
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut source.observation
    else {
        unreachable!()
    };
    result.request_end = BlockingRequestState::Missing;
    let references = current_references(&source, &rows);
    let observed = rows
        .iter()
        .zip(&references)
        .map(|(observation, reference)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let update = analyze_diagnostic_blocking(
        &source,
        &references[0].capture_ref(),
        &observed,
        &checkpoint,
        "2026-11-13T11:00:01Z",
        None,
    )
    .unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert!(episode.recovery.is_none());
    assert!(episode.matches_blocking_input(&source, references.iter().zip(&rows)));
    let graph = {
        let frame = &ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
        crate::blocking::analyze_activity_in(
            frame,
            crate::test_support::engine(&roster, &frame.source().target.engine()),
        )
    }
    .unwrap()
    .unwrap();
    let prepared = graph
        .chains
        .iter()
        .find(|chain| {
            matches!(
                chain.tree.owner,
                Some(ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, .. })
            )
        })
        .unwrap();
    assert!(prepared.tree.context.is_none());
    assert_eq!(prepared.tree.session, "0");
}

#[test]
fn typed_graph_keys_survive_decoration_when_known_and_unknown_owners_share_a_display_pid() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, result, mut rows) = fixture(true);
    rows[0].wait.as_mut().unwrap().owners.retain(|owner| matches!(owner, ActivityWaitOwner::Session { .. }));
    rows[1].key.request = rows[0].key.request.clone();
    rows[1].key.transaction = None;
    rows[1].idle = false;
    rows[1].request_counters = Some(ActivityCounters::default());
    rows[1].statement_identity = Some(NativeIdentity::new("current-owner-request"));
    rows[1].state = "running".into();
    rows[1].waiting_on_lock = Some(true);
    rows[1].wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("Lock: relation".into()),
        elapsed_ms: None,
        resources: None,
        owners: vec![ActivityWaitOwner::Session { id: "43".into(), generation: None }],
    });
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    assert!(frame.accepts_focused_blocking(&result));
    let graph = {
        let frame = &frame;
        crate::blocking::analyze_activity_in(
            frame,
            crate::test_support::engine(&roster, &frame.source().target.engine()),
        )
    }
    .unwrap()
    .unwrap();
    let [chain] = graph.chains.as_slice() else { panic!("one native chain through an unresolved generation") };
    assert_eq!(chain.tree.session, "43");
    assert_eq!(chain.tree.children[0].session, "43");
    assert_ne!(chain.tree.key, chain.tree.children[0].key);
    assert_ne!(chain.tree.owner, chain.tree.children[0].owner);
    assert!(chain.tree.context.is_none());
    assert!(chain.tree.children[0].context.is_some());
    assert_eq!(chain.waiters, 2);
    assert_eq!(graph.waiting, 2);
    assert!(!frame.has_complete_owner_context(&result));
}

#[test]
fn a_same_session_relationship_keeps_both_requests_but_never_selects_an_owner_request_or_completes_analysis() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, _, mut rows) = fixture(true);
    let waiter = rows[0].key.session.clone();
    rows[0].wait.as_mut().unwrap().owners =
        vec![ActivityWaitOwner::Session { id: waiter.id, generation: Some(waiter.generation) }];
    let mut peer = rows[0].clone();
    peer.key.request.as_mut().unwrap().id = "other-request".into();
    peer.statement_identity = Some(NativeIdentity::new("other-native-request-statement"));
    peer.wait = None;
    peer.waiting_on_lock = None;
    rows[1] = peer;
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut source.observation
    else {
        unreachable!()
    };
    let (_, checkpoint) = original_checkpoint(&result.focus);
    let result = result.as_ref().clone();
    let frame = ActivityFrameEvidence::new(&source, &borrowed(&rows), true).unwrap();
    assert!(frame.accepts_focused_blocking(&result));
    let relationships = ActivityEvidence::blocking_observations_for_engine(&rows, &source.target.engine()).unwrap();
    assert_eq!(relationships.len(), 1);
    assert!(relationships[0].reports_waiter_session_id());
    assert!(relationships[0].owner_observed);
    assert!(!frame.has_complete_owner_context(&result));
    assert!(
        {
            let frame = &frame;
            crate::blocking::analyze_activity_in(
                frame,
                crate::test_support::engine(&roster, &frame.source().target.engine()),
            )
        }
        .unwrap()
        .is_none(),
        "no invented cross-request owner chain"
    );
    let references = current_references(&source, &rows);
    let observed = rows
        .iter()
        .zip(&references)
        .map(|(observation, reference)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let update = analyze_diagnostic_blocking(
        &source,
        &references[0].capture_ref(),
        &observed,
        &checkpoint,
        "2026-11-13T11:00:01Z",
        None,
    )
    .unwrap();
    assert_eq!(update.checkpoint.episodes[0].analysis, DiagnosticAnalysisStatus::Partial);
    assert!(
        update.checkpoint.episodes[0].report.is_some(),
        "the authentic raw relationship remains explained as unresolved"
    );
}

/// Without a row, only the texts say that this read belongs to the incident.
#[test]
fn a_chain_that_is_gone_leaves_its_statements_if_the_server_still_knew_them() {
    let with_hash = |id: &str| ActivityObservation { query_hash: Some("AB12".into()), ..frames::request(id) };
    for known in [true, false] {
        let (mut source, asked, rows) = fixture_from(true, frames::source(1), with_hash);
        let (_, checkpoint) = original_checkpoint(&asked.focus);
        let input = current_references(&source, &rows)[0].capture_ref();
        let at = culprit_model::UtcInstant::parse(&asked.focus.original_observed_at).unwrap();
        let SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
            ..
        } = &mut source.observation
        else {
            unreachable!()
        };
        snapshot.observations = 0;
        snapshot.coverage = StateSourceCoverage::observed("focused-blocking".into(), 0, false);
        result.binding = FocusedRequestBinding::ParticipantMissing;
        result.membership = FocusedRequestMembership::NotObserved;
        result.request_end = BlockingRequestState::NotRead;
        result.closure.status = BlockingClosureStatus::NotRead;
        if known {
            result.chain.answers = vec![ChainAnswer {
                statement: DefinitionPayload::from_redacted_text("UPDATE orders SET paid = ?".into()),
                ..ChainAnswer::about(&ChainMember::of(&asked.focus.original))
            }];
        }
        let watch = culprit_checks::blocking::watched(
            None,
            (&asked.focus.partition, &asked.focus.parent.source_scope_id),
            &at,
            true,
        );
        let checkpoint = DiagnosticCheckpoint { watches: watch.into(), ..checkpoint };
        let update =
            analyze_diagnostic_blocking(&source, &input, &[], &checkpoint, "2026-11-13T11:00:01Z", None).unwrap();
        let remembered: Vec<_> = update.checkpoint.watches.iter().flat_map(|watch| watch.captures()).collect();
        assert_eq!(
            remembered,
            if known { vec![&input] } else { vec![] },
            "the next incident can show the text at once"
        );
        let episode = &update.checkpoint.episodes[0];
        let issue =
            if known { DiagnosticAnalysisIssue::OnlyStatements } else { DiagnosticAnalysisIssue::NativeContextGone };
        assert_eq!((episode.issue.as_ref(), episode.report.is_none()), (Some(&issue), true));
        let kept: Vec<_> = episode.answers.iter().map(|answer| &answer.capture).collect();
        assert_eq!(kept, if known { vec![&input] } else { vec![] });
        assert_eq!(episode.recovery, None, "a later look at the sessions says nothing about the end of the wait");
    }
}

/// One follow-up about the same wait, with what `change` makes of its answer.
fn follow_up(
    checkpoint: &DiagnosticCheckpoint,
    sequence: &str,
    change: impl FnOnce(&mut ActivityBlockingFocusResult, &[ActivityObservation]),
) -> (DiagnosticCheckpoint, DiagnosticCaptureRef) {
    let (mut source, _, mut rows) = fixture(true);
    rows[0].wait.as_mut().unwrap().owners.retain(|owner| matches!(owner, ActivityWaitOwner::Session { .. }));
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result: read }), .. } =
        &mut source.observation
    else {
        unreachable!()
    };
    change(read, &rows);
    let references = references_of(&format!("read-{sequence}"), sequence, &source, &rows);
    let observed = rows
        .iter()
        .zip(&references)
        .map(|(observation, reference)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let input = references[0].capture_ref();
    let at = "2026-11-13T11:00:01Z";
    let update = analyze_diagnostic_blocking(&source, &input, &observed, checkpoint, at, None).unwrap();
    (update.checkpoint, input)
}

/// The first answer named the statement of the blocker. By the next one the blocker runs something else, and only the
/// text of another session is new.
#[test]
fn the_text_of_a_blocker_stays_in_the_case_when_a_later_answer_has_other_texts() {
    let (_, asked, _) = fixture(true);
    let (_, opened) = original_checkpoint(&asked.focus);
    let late = MissingPart { part: AnswerPart::ObjectName, reason: MissingReason::NotInTime };
    let read = |checkpoint: &DiagnosticCheckpoint, sequence: &str, texts: &[(&str, &str)]| {
        follow_up(checkpoint, sequence, |read, rows| {
            let about = |(session, text): &(&str, &str)| {
                let mut row = rows[1].clone();
                row.key.session.id = (*session).into();
                let statement = DefinitionPayload::from_redacted_text((*text).into());
                ChainAnswer { statement, ..ChainAnswer::about(&ChainMember::of(&row)) }
            };
            read.chain.answers = texts.iter().map(about).collect();
            read.chain.missing = vec![late.clone()];
        })
    };
    let (first, first_input) = read(&opened, "2", &[("43", "UPDATE orders SET paid = ?")]);
    let (second, second_input) = read(&first, "3", &[("43", "SELECT ?"), ("44", "DELETE orders")]);
    let (third, _) = read(&second, "4", &[("44", "DELETE orders")]);
    let [head, other] = third.episodes[0].answers.as_slice() else { panic!("two of them said something new") };
    assert_eq!((&head.capture, head.has_text_of_a_blocker), (&first_input, true));
    assert!(head.adds.iter().any(|one| one.session.id == "43" && one.parts.contains(&AnsweredPart::Text)));
    assert_eq!((&other.capture, other.has_text_of_a_blocker), (&second_input, false));
    assert_eq!(other.adds.iter().map(|one| one.session.id.as_str()).collect::<Vec<_>>(), ["44"]);
    let mut twice = third.clone();
    twice.episodes[0].answers.push(head.clone());
    assert!(third.is_valid() && !twice.is_valid(), "a case refers to each of them once");
}

/// The follow-up read who waits for whom, and one of its later questions ran out of time. The chain counts, the incident
/// says why the rest is missing, and the next poll asks again.
#[test]
fn a_part_that_ran_out_of_time_keeps_the_question_open_and_never_costs_an_answer_that_is_there() {
    use DiagnosticAnalysisStatus::{Analyzed, Partial};
    let late = |part| MissingPart { part, reason: MissingReason::NotInTime };
    let refused = MissingReason::Refused { code: ErrorCode::PermissionDenied };
    let late_issue = Some(DiagnosticAnalysisIssue::not_in_time());
    let answered = |checkpoint: &DiagnosticCheckpoint, sequence: &str, missing: Vec<MissingPart>| {
        follow_up(checkpoint, sequence, |read, _| read.chain.missing = missing)
    };
    let (_, asked, _) = fixture(true);
    let (_, opened) = original_checkpoint(&asked.focus);
    let read_by = |checkpoint: &DiagnosticCheckpoint| {
        checkpoint.episodes[0].report.as_ref().map(|report| report.evidence().capture_ref())
    };

    let (first, first_input) = answered(&opened, "2", vec![late(AnswerPart::Statements)]);
    let episode = &first.episodes[0];
    assert_eq!((episode.analysis, &episode.issue), (Partial, &late_issue));
    assert_eq!(read_by(&first).as_ref(), Some(&first_input), "the chain is there without the texts");

    // The next one lacks a part of the chain too, so it doesn't take the place of the first.
    let (again, _) = answered(&first, "3", vec![late(AnswerPart::Locks)]);
    assert_eq!((again.episodes[0].analysis, &again.episodes[0].issue), (Partial, &late_issue));
    assert_eq!(read_by(&again).as_ref(), Some(&first_input));

    // This one has the whole chain, and only a name is still open.
    let (whole, whole_input) = answered(&first, "4", vec![late(AnswerPart::ObjectName)]);
    assert_eq!((whole.episodes[0].analysis, read_by(&whole).as_ref()), (Partial, Some(&whole_input)));

    // Asking again wouldn't change a refusal.
    let denied = MissingPart { part: AnswerPart::Statements, reason: refused };
    let (ended, _) = answered(&opened, "5", vec![denied]);
    assert_eq!((ended.episodes[0].analysis, &ended.episodes[0].issue), (Analyzed, &None));
}

#[test]
fn a_question_names_each_session_of_the_same_poll_once_and_every_answer_is_about_one_of_them() {
    let (_, result, _) = fixture(true);
    let other = |id: &str| {
        let mut row = result.focus.original.clone();
        row.key.session.id = id.into();
        ChainMember::of(&row)
    };
    let answer = |id: &str| ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("SELECT ?".into()),
        ..ChainAnswer::about(&other(id))
    };
    let accepts = |members: Vec<_>, answers: Vec<_>| {
        let chain = AskedChain { members, ..AskedChain::default() };
        result.focus.accepts_chain(&chain)
            && result.focus.is_answered_by(&chain, &ChainAnswers { answers, ..Default::default() })
    };
    assert!(accepts(vec![other("43"), other("44")], vec![answer("44"), answer("42")]));
    assert!(!accepts(vec![other("43"), other("43")], vec![]), "twice");
    assert!(!accepts(vec![other("42")], vec![]), "the request itself is in the question already");
    let many = |last: u32| (43..=last).map(|id| other(&id.to_string())).collect::<Vec<_>>();
    assert!(accepts(many(53), vec![]) && !accepts(many(54), vec![]), "twelve with the request itself");
    assert!(!accepts(vec![other("43")], vec![answer("44")]), "nobody asked about it");
    assert!(!accepts(vec![other("43")], vec![answer("43"), answer("43")]));
    let mut exchanged = answer("43");
    exchanged.ran = None;
    assert!(!accepts(vec![other("43")], vec![exchanged]), "the session ran something else");
}

/// The poll saw the head in transaction 9001. What is said about its lock later is about the same transaction, or it
/// doesn't count.
#[test]
fn a_proof_from_a_later_reading_counts_only_for_the_transaction_that_the_poll_saw() {
    let (_, result, _) = fixture(true);
    let mut head = result.focus.original.clone();
    head.key.session.id = "43".into();
    crate::telemetry::activity::tests::native_session_context(&mut head, "running", "2020-01-01T07:00:00");
    let native = head.session_context.as_mut().and_then(|session| session.native.as_deref_mut());
    let Some(crate::telemetry::activity::SessionNativeContext::Mssql(native)) = native else {
        panic!("SQL Server's session")
    };
    let id = "9001".to_owned();
    native.transaction =
        Some(MssqlSessionTransaction { id, began_without_offset: None, opened_by_user: Some(false), log_bytes: None });
    let head = ChainMember::of(&head);
    let answers = |head: &ChainMember, lock: LockTaker, transaction: Option<&str>, mode: Option<HeldLockMode>| {
        let held = transaction.map(|transaction| HeldLock {
            seen_at: "2026-11-13T11:00:01Z".into(),
            transaction: transaction.into(),
            resource: ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new("a row") },
            mode,
        });
        let answer = ChainAnswer { lock: Some(lock), held, ..ChainAnswer::about(head) };
        let said = ChainAnswers { answers: vec![answer], ..Default::default() };
        result.focus.is_answered_by(&AskedChain::of([head.clone()]), &said)
    };
    let accepts = |lock: LockTaker, transaction: Option<&str>| answers(&head, lock, transaction, None);
    let basis = culprit_model::derived_diagnosis::DerivedLockBasis::ServerListed;
    for proven in [LockTaker::Statement { basis }, LockTaker::ProbablyStatement] {
        assert!(accepts(proven.clone(), Some("9001")), "{proven:?}");
        assert!(!accepts(proven.clone(), Some("9002")), "another transaction");
        assert!(!accepts(proven, None), "nobody knows which transaction had the lock");
    }
    assert!(!accepts(LockTaker::LastRequest { basis }, Some("9001")), "the request still ran, so it had no last one");
    let unknown = LockTaker::Unknown { reason: DerivedUnproven::StatementChanged };
    assert!(accepts(unknown.clone(), None) && accepts(unknown.clone(), Some("9001")));
    assert!(!accepts(unknown, Some("9002")));

    let ended = EndedRequest { began: "2020-01-01T07:00:01".into(), ended: "2020-01-01T07:00:02".into() };
    let idle = ChainMember { statement: None, code: None, query_hash: None, last_request: Some(ended), ..head.clone() };
    let changed = |mode| answers(&idle, LockTaker::LastRequestChangesObject, Some("9001"), mode);
    let mode = |changes_object| Some(HeldLockMode { native: "of this server".into(), changes_object });
    assert!(changed(mode(true)));
    assert!(!changed(mode(false)) && !changed(None), "the lock isn't the one of a change");
}
