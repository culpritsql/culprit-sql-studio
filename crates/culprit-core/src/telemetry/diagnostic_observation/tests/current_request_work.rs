use super::{
    ActivityCondition, ActivityObservation, CaptureIdentity, CaptureRevision, CollectionDescription, DatabaseIdentity,
    DefinitionPayload, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticCheckpoint,
    DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticObservationUpdate, DiagnosticSignal,
    ExportedRecord, NativeActivityIdentity, NativeIdentity, PayloadUnavailable, SnapshotDataset, SourceContinuity,
    SourceObservation, SourcePartition, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, actor, digest,
    frame, from_changed_source, observe, observe_again,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{
    ActivityRequestFocus, DiagnosticFocus, FocusedRecipeKind, FocusedRequestResult, RecipeSelector,
    analyze_diagnostic_current_request_work,
};
use crate::telemetry::{DiagnosticFocusPlan, DiagnosticFocusUpdate};
use culprit_model::coverage::HiddenStart;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{Counter, UnplacedAnswer};
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation;
use culprit_mysql_knowledge::request_work::{MysqlCurrentRequestWork, MysqlStageObservation};
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::declared_reads::ReadRow;

fn current_actor() -> ActivityObservation {
    let mut row = actor();
    row.key.session = NativeActivityIdentity { id: "51".into(), generation: "700".into() };
    row.key.request = Some(NativeActivityIdentity { id: "19".into(), generation: "1000".into() });
    row.statement_identity =
        row.key.request.as_ref().and_then(|request| {
            culprit_mysql_knowledge::activity::activity_statement_identity(&row.key.session, request)
        });
    row.wait = None;
    row.state = "executing".into();
    row.elapsed_ms = Some(Counter::new(420_000));
    row
}

fn current_frame(
    sequence: u64,
    observations: Vec<ActivityObservation>,
    local: bool,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, mut input, rows) = frame(sequence, observations, true);
    source.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MYSQL, "app", "fixture.invalid", 3306, None)
            .into();
    if local {
        source.partition = SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MYSQL,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("synthetic-native-system"),
                native: NativeIdentity::new("synthetic-native-member"),
            }),
            epoch: source.observation.activity().unwrap().epoch.clone(),
        };
    }
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    native.database_writable = Some(true);
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(ordinal, (_, observation))| {
            let exported = ExportedRecord::new_in(
                &source,
                &input.capture,
                TelemetryRecord::from(observation.clone()),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            let reference =
                DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, ordinal as u32).unwrap();
            (reference, observation)
        })
        .collect();
    (source, input, rows)
}

fn original() -> (DiagnosticObservationUpdate, ActivityRequestFocus) {
    let update = observe_again(&current_frame(1, vec![current_actor()], true));
    let [(_, DiagnosticFocus::CurrentRequestWork { focus })] = update.focuses.as_slice() else {
        panic!("one existing long-running question")
    };
    let focus = focus.as_ref().clone();
    (update, focus)
}

#[test]
fn later_token_loss_preserves_the_pinned_original_question_without_borrowing_a_replacement() {
    let first = current_frame(1, vec![current_actor()], true);
    let observed = observe_again(&first);
    let mut missing = current_actor();
    missing.statement_identity = None;
    let later = current_frame(2, vec![missing], true);
    let updated = observe(&later, Some(&observed.checkpoint));
    let episode = &updated.checkpoint.episodes[0];
    assert_eq!(episode.first, first.2[0].0);
    assert_eq!(episode.latest, later.2[0].0);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.issue.is_none() && updated.focuses.is_empty());
    assert!(matches!(
        episode.plan_focus(&first.0, &first.2[0].1, &first.2[0].0).unwrap(),
        DiagnosticFocusPlan::Ready(_)
    ));
    assert_eq!(
        episode.plan_focus(&later.0, &later.2[0].1, &later.2[0].0).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
            part: MissingIdentity::Statement
        })
    );
}

fn result(
    focus: &ActivityRequestFocus,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
    complete: bool,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, crate::Observation)>) {
    let roster = culprit_portable_roster::builtin_roster();
    let request = focus.original.key.request.as_ref().unwrap();
    let point = MysqlCurrentRequestWorkObservation {
        observed_at: "2020-01-01T00:02:00Z".into(),
        actor: focus.original.key.clone(),
        database: "app".into(),
        scope: focus.original.scope,
        statement_identity: focus.statement_identity.clone().unwrap(),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        work: Box::new(MysqlCurrentRequestWork {
            thread_id: focus.original.key.session.generation.clone(),
            statement_event_id: request.id.clone(),
            timer_start_ps: request.generation.clone(),
            timer_wait_ps: Some(Counter::new(9_007_199_254_740_993)),
            rows_examined: Some(Counter::new(9_007_199_254_740_993)),
            rows_sent: Some(Counter::new(1)),
            created_tmp_tables: Some(Counter::new(3)),
            created_tmp_disk_tables: Some(Counter::new(2)),
            sort_merge_passes: Some(Counter::new(7)),
            stage: MysqlStageObservation::NotObserved,
        }),
    };
    let count = u32::from(membership == FocusedRequestMembership::Observed);
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: if binding == FocusedRequestBinding::UnverifiedOriginalScope {
            SourcePartition::InstanceLocal { member: None, epoch: None }
        } else {
            focus.partition.clone()
        },
        source: culprit_mysql_knowledge::reads::sources::CURRENT_REQUEST_WORK.name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_request(
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: point.observed_at.clone(),
                observed_until: point.observed_at.clone(),
                records: count,
                sources: vec![StateSourceCoverage::observed(
                    culprit_mysql_knowledge::reads::sources::CURRENT_REQUEST_WORK.name.into(),
                    count,
                    complete,
                )],
            },
            Box::new(FocusedRequestResult {
                focus: Some(Box::new(focus.clone())),
                database_writable: focus.database_writable,
                binding,
                membership,
            }),
        ),
    };
    let input = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "synthetic-current-work-result".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "20".into(),
            }),
        },
        manifest_sha256: digest(b"sealed current work result").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let rows = if count == 0 {
        vec![]
    } else {
        let row = crate::Observation::engine_sample(
            source.source.as_str(),
            point.key().unwrap(),
            culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(Box::new(point)).into(),
        );
        let exported = ExportedRecord::new_in(
            &source,
            &input.capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        vec![(DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, 0).unwrap(), row)]
    };
    (source, input, rows)
}

fn apply(
    input: &(CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, crate::Observation)>),
    previous: &DiagnosticCheckpoint,
) -> DiagnosticFocusUpdate {
    let records = super::operational_records(&input.2);
    let rows = super::original_rows(&input.2, &records);
    analyze_diagnostic_current_request_work(&input.0, &input.1, &rows, previous, "2020-01-01T01:00:00Z", None).unwrap()
}

#[test]
fn existing_long_running_activity_gets_one_source_bound_question_without_a_new_signal_or_threshold() {
    let (update, focus) = original();
    assert_eq!(update.checkpoint.episodes.len(), 1);
    let episode = &update.checkpoint.episodes[0];
    assert!(matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }));
    assert!(episode.matches_current_request_work_focus(&focus));
    let question = DiagnosticFocus::CurrentRequestWork { focus: Box::new(focus.clone()) };
    assert_eq!(question.selector(), RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork));
    assert_eq!(DiagnosticFocus::from_selection(&question.activity_selection().unwrap()), Some(question));
    assert_eq!(focus.original, current_actor());
}

#[test]
fn logical_original_scope_stays_structural_but_cannot_borrow_current_member_authority() {
    let frame = current_frame(1, vec![current_actor()], false);
    let update = observe_again(&frame);
    assert!(update.focuses.is_empty());
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Member }));
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(episode.first, frame.2[0].0);
    assert_eq!(episode.latest, frame.2[0].0);
    assert_eq!(update.revisions.len(), 1);
    assert_eq!(update.revisions[0].episode, *episode, "immutable history records the explicit missing-origin issue");
    let focus = ActivityRequestFocus {
        parent: frame.2[0].0.clone(),
        target: frame.0.target.clone(),
        partition: SourcePartition::Target,
        database_writable: Some(true),
        source: frame.0.source.clone(),
        epoch: Some("native-epoch".into()),
        original_observed_at: frame.0.observation.activity().unwrap().at.clone(),
        original: frame.2[0].1.clone(),
        statement_identity: frame.2[0].1.statement_identity.clone(),
    };
    assert!(focus.is_current_request_work_focus(), "logical scope is a valid standalone unverified lookup");
    assert!(!episode.matches_current_request_work_focus(&focus));
    assert_eq!(
        episode.plan_focus(&frame.0, &frame.2[0].1, &frame.2[0].0).unwrap(),
        DiagnosticFocusPlan::NotRequired,
        "observation already recorded the terminal missing-origin gap"
    );
    let pending = DiagnosticEpisode::start(
        episode.scope.clone(),
        episode.signal.clone(),
        episode.first_seen_at.clone(),
        episode.first.clone(),
    )
    .unwrap();
    for state in [DiagnosticAnalysisStatus::Pending, DiagnosticAnalysisStatus::Deferred] {
        let mut question = pending.clone();
        question.analysis = state;
        question.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
        assert_eq!(
            question.plan_focus(&frame.0, &frame.2[0].1, &frame.2[0].0).unwrap(),
            DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
                part: MissingIdentity::Member
            })
        );
    }
    assert!(!episode.analysis.needs_work(), "reporting missing authority does not reopen a terminal stage");
}

#[test]
fn a_long_request_is_asked_about_although_the_server_hides_its_start() {
    let (_, known) = original();
    let frame = from_changed_source(current_frame(1, vec![current_actor()], true), |source| {
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
        let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
        snapshot.coverage = snapshot.coverage.clone().with_hidden_start(Some(HiddenStart { answer, ran_since: None }));
        snapshot.epoch = None;
        let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!("a named server") };
        *epoch = None;
    });
    let update = observe_again(&frame);
    let [(_, DiagnosticFocus::CurrentRequestWork { focus })] = update.focuses.as_slice() else {
        panic!("the same question as with the start: {:?}", update.checkpoint.episodes[0].issue)
    };
    assert!(focus.is_valid());
    assert_eq!((&focus.epoch, focus.partition.member()), (&None, known.partition.member()));
    assert_eq!((&focus.original.key, &focus.statement_identity), (&known.original.key, &known.statement_identity));
    assert!(update.checkpoint.episodes[0].matches_current_request_work_focus(focus));

    let unsaid = from_changed_source(frame, |source| {
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("a poll") };
        snapshot.coverage.hidden_start = None;
        (snapshot.coverage.state, snapshot.coverage.complete_scope) = (culprit_model::SourceState::Partial, false);
    });
    let update = observe_again(&unsaid);
    assert!(update.focuses.is_empty());
    assert!(update.checkpoint.episodes.is_empty(), "its engine has to say that its sessions can be followed");
}

#[test]
fn unsupported_or_missing_native_event_tokens_never_become_a_hash_or_sql_based_focus() {
    for identity in [None, Some(NativeIdentity::new("same-query-hash"))] {
        let mut actor = current_actor();
        actor.statement_identity = identity;
        actor.query_hash = Some("same-query-hash".into());
        let frame = current_frame(1, vec![actor], true);
        let update = observe_again(&frame);
        assert!(update.focuses.is_empty());
        assert_eq!(
            update.checkpoint.episodes[0].issue,
            Some(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement })
        );
        let observed = &update.checkpoint.episodes[0];
        assert_eq!(observed.analysis, DiagnosticAnalysisStatus::Unresolved);
        assert_eq!(
            observed.plan_focus(&frame.0, &frame.2[0].1, &frame.2[0].0).unwrap(),
            DiagnosticFocusPlan::NotRequired
        );
        let pending = DiagnosticEpisode::start(
            observed.scope.clone(),
            observed.signal.clone(),
            observed.first_seen_at.clone(),
            observed.first.clone(),
        )
        .unwrap();
        assert_eq!(
            pending.plan_focus(&frame.0, &frame.2[0].1, &frame.2[0].0).unwrap(),
            DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
                part: MissingIdentity::Statement
            })
        );
    }
    let mut ordinary = actor();
    ordinary.elapsed_ms = Some(Counter::new(420_000));
    ordinary.wait = None;
    let unsupported = frame(1, vec![ordinary], true);
    let update = observe_again(&unsupported);
    assert!(update.focuses.is_empty(), "ordinary other-source long-running facts retain their own existing policy");
    assert_eq!(
        update.checkpoint.episodes[0].plan_focus(&unsupported.0, &unsupported.2[0].1, &unsupported.2[0].0).unwrap(),
        DiagnosticFocusPlan::NotRequired
    );
}

#[test]
fn matched_native_work_retains_exact_raw_evidence_without_rewriting_the_symptom_or_runtime() {
    let (first, focus) = original();
    let captured = result(&focus, FocusedRequestBinding::Matched, FocusedRequestMembership::Observed, true);
    let update = apply(&captured, &first.checkpoint);
    let next = &update.checkpoint.episodes[0];
    assert_eq!(next.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert_eq!(next.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(next.latest, first.checkpoint.episodes[0].latest);
    assert_eq!(next.last_seen_at, first.checkpoint.episodes[0].last_seen_at);
    assert!(next.recovery.is_none());
    let report = next.report.as_ref().unwrap();
    assert_eq!(report.evidence(), &captured.2[0].0);
    assert_eq!(report.references().count(), 1);
    let [(reference, row)] = captured.2.as_slice() else { panic!() };
    let record = TelemetryRecord::Operational(row.clone());
    let rows = [crate::telemetry::DiagnosticOriginalRow { reference, record: &record }];
    next.verify_focused_rows(&captured.0, &rows, None).unwrap();
    assert!(update.revisions[0].inputs.contains(&focus.parent));
    assert!(update.revisions[0].inputs.contains(&captured.2[0].0));
    let baseline = current_frame(1, vec![current_actor()], true);
    assert_eq!(
        next.plan_focus(&baseline.0, &baseline.2[0].1, &baseline.2[0].0).unwrap(),
        DiagnosticFocusPlan::NotRequired,
        "a completed exact native lookup cannot run again"
    );
}

#[test]
fn missing_changed_unverified_and_partial_points_preserve_the_incident_and_analysis_debt() {
    let (first, focus) = original();
    for (binding, membership) in [
        (FocusedRequestBinding::Matched, FocusedRequestMembership::NotObserved),
        (FocusedRequestBinding::ParticipantMissing, FocusedRequestMembership::NotObserved),
        (FocusedRequestBinding::ParticipantChanged, FocusedRequestMembership::NotObserved),
        (FocusedRequestBinding::UnverifiedOriginalScope, FocusedRequestMembership::Unavailable),
        (FocusedRequestBinding::Matched, FocusedRequestMembership::Unavailable),
        (FocusedRequestBinding::Matched, FocusedRequestMembership::Observed),
    ] {
        let captured = result(&focus, binding, membership, false);
        let update = apply(&captured, &first.checkpoint);
        let next = &update.checkpoint.episodes[0];
        assert_eq!(next.analysis, DiagnosticAnalysisStatus::Partial, "{binding:?}/{membership:?}");
        assert_eq!(next.lifecycle, DiagnosticLifecycle::Active);
        assert!(next.recovery.is_none() && next.analysis.needs_work());
        assert_eq!(next.first, first.checkpoint.episodes[0].first);
    }
}

#[test]
fn a_request_that_ended_keeps_what_was_read_about_it_and_a_late_result_changes_nothing() {
    let (first, focus) = original();
    let read = |membership, complete| result(&focus, FocusedRequestBinding::Matched, membership, complete);
    for (answer, analysis, issue) in [
        (None, DiagnosticAnalysisStatus::Unresolved, DiagnosticAnalysisIssue::NativeContextGone),
        (
            Some(read(FocusedRequestMembership::NotObserved, false)),
            DiagnosticAnalysisStatus::Unresolved,
            DiagnosticAnalysisIssue::NativeContextGone,
        ),
        (
            Some(read(FocusedRequestMembership::Observed, false)),
            DiagnosticAnalysisStatus::Partial,
            DiagnosticAnalysisIssue::EvidenceUnavailable,
        ),
    ] {
        let before =
            answer.map_or_else(|| first.checkpoint.clone(), |answer| apply(&answer, &first.checkpoint).checkpoint);
        let ended = observe(&current_frame(3, vec![], true), Some(&before));
        let [revision] = ended.revisions.as_slice() else { panic!("the poll ends one incident") };
        let closed = &revision.episode;
        assert_eq!(closed.lifecycle, DiagnosticLifecycle::Resolved);
        assert_eq!((closed.analysis, closed.issue.clone()), (analysis, Some(issue)));
        assert_eq!(closed.report, before.episodes[0].report);
        assert_eq!(closed.first, first.checkpoint.episodes[0].first);
        assert!(ended.checkpoint.episodes.is_empty());
        let late = apply(&read(FocusedRequestMembership::Observed, true), &ended.checkpoint);
        assert!(late.revisions.is_empty() && late.checkpoint.episodes.is_empty());
    }
}

#[test]
fn altered_raw_points_or_receipts_fail_and_partial_evidence_cannot_claim_complete_analysis() {
    let roster = culprit_portable_roster::builtin_roster();
    let (first, focus) = original();
    let mut captured = result(&focus, FocusedRequestBinding::Matched, FocusedRequestMembership::Observed, true);
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(point),
    )) = &mut captured.2[0].1.body
    else {
        panic!()
    };
    point.work.created_tmp_disk_tables = Some(Counter::new(999));
    let records = super::operational_records(&captured.2);
    let rows = super::original_rows(&captured.2, &records);
    assert!(
        analyze_diagnostic_current_request_work(
            &captured.0,
            &captured.1,
            &rows,
            &first.checkpoint,
            "2020-01-01T01:00:00Z",
            None
        )
        .is_err()
    );
    let partial = result(&focus, FocusedRequestBinding::Matched, FocusedRequestMembership::Observed, false);
    let update = apply(&partial, &first.checkpoint);
    let mut forged = update.checkpoint.episodes[0].clone();
    forged.analysis = DiagnosticAnalysisStatus::Analyzed;
    let exported = ExportedRecord::new_in(
        &partial.0,
        &partial.1.capture,
        TelemetryRecord::Operational(partial.2[0].1.clone()),
        crate::test_support::engine(&roster, &partial.0.target.engine()),
    )
    .unwrap();
    assert!(!forged.report_matches_observation(&partial.0, &exported));
}

#[test]
fn a_point_from_an_undeclared_native_source_cannot_supply_the_report() {
    let (first, focus) = original();
    let mut captured = result(&focus, FocusedRequestBinding::Matched, FocusedRequestMembership::Observed, true);
    let update = apply(&captured, &first.checkpoint);
    let episode = &update.checkpoint.episodes[0];
    captured.2[0].1.source = "another-native-source".into();
    assert!(!captured.2[0].1.is_valid());
    let [(reference, row)] = captured.2.as_slice() else { panic!() };
    let record = TelemetryRecord::Operational(row.clone());
    let rows = [crate::telemetry::DiagnosticOriginalRow { reference, record: &record }];
    assert!(episode.verify_focused_rows(&captured.0, &rows, None).is_err());
}
