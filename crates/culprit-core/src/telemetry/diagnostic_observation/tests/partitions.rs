use super::{
    ActivityObservation, CollectionDescription, DiagnosticAnalysisIssue, DiagnosticCaptureRef, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof, DiagnosticSignal, ExportedRecord,
    NativeIdentity, SourceObservation, SourcePartition, TelemetryRecord, actor, after_fifteen_quiet_minutes, frame_at,
    from_changed_source, lock_wait_actor, observe, waits::waiter,
};
use crate::telemetry::{
    DiagnosticFocus, MssqlPrerequisite, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
};
use culprit_model::{
    SharedResourceIdentity, SharedResourceKind, UtcInstant,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityWaitOwner, activity::TransactionWaitOwner, collector_fleet::MissingIdentity};

pub(super) fn partition(member: Option<&str>, epoch: Option<&str>) -> SourcePartition {
    SourcePartition::InstanceLocal {
        member: member.map(|member| SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("logical-db-native-id"),
            native: NativeIdentity::new(member),
        }),
        epoch: epoch.map(str::to_owned),
    }
}

fn local_frame(
    sequence: u64,
    partition: SourcePartition,
    rows: Vec<ActivityObservation>,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    local_frame_at(sequence, sequence, partition, rows)
}

fn local_frame_at(
    minute: u64,
    sequence: u64,
    partition: SourcePartition,
    rows: Vec<ActivityObservation>,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let qualified = partition.is_qualified();
    let frame = frame_at(minute, sequence, rows, qualified, culprit_portable_roster::engine_ids::MSSQL, 1433);
    from_changed_source(frame, |source| {
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.epoch = partition.native_epoch().map(str::to_owned);
        native.database_writable = Some(true);
        source.partition = partition;
    })
}

fn output_stage(sequence: u64) -> (DiagnosticEpisode, SourceReadFocus, CollectionDescription, ExportedRecord) {
    let mut row = actor();
    row.key.request.as_mut().unwrap().generation = format!("request-{sequence}");
    let wait = row.wait.as_mut().unwrap();
    wait.native_type = Some("ASYNC_NETWORK_IO".into());
    wait.identified_resources.clear();
    let frame = local_frame(sequence, partition(Some("member-a"), Some("start")), vec![row]);
    let episode = observe(&frame, None)
        .checkpoint
        .episodes
        .into_iter()
        .find(|episode| matches!(episode.signal, DiagnosticSignal::ClientResultOutput { .. }))
        .unwrap();
    let (reference, row) = &frame.2[0];
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let original = ExportedRecord::new_in(
        &frame.0,
        &frame.1.capture,
        TelemetryRecord::from(row.clone()),
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
        &episode,
        &frame.0,
        reference,
        &original,
    )
    .unwrap()
    .unwrap();
    let episode = episode.enroll_source_read(focus.clone()).unwrap();
    (episode, focus, frame.0, original)
}

#[test]
fn saved_output_grant_stages_check_structure_before_reading_native_wait_policy() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe;

    let (valid, focus, source, original) = output_stage(1);
    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let mut malformed = serde_json::to_value(&valid).unwrap();
    malformed["revision"] = serde_json::json!("0");
    assert_eq!(observe(|| serde_json::from_value::<DiagnosticEpisode>(malformed).is_err()), (true, 0, 0, 0));
    let mut inconsistent = valid.clone();
    inconsistent.id = culprit_model::plan::digest(b"another episode");
    for (episode, valid_body) in [(valid, true), (inconsistent, false)] {
        let bytes = serde_json::to_vec(&episode).unwrap();
        let (decoded, membership, native, profile) =
            observe(|| serde_json::from_slice::<DiagnosticEpisode>(&bytes).unwrap());
        assert_eq!((membership, native, profile), (0, 0, 0));
        assert_eq!(observe(|| decoded.is_valid()), (valid_body, 0, 0, 0));
        if valid_body {
            assert_eq!(observe(|| full.admit_value(&decoded)), (Ok(()), 1, 1, 0));
            let refusal = excluding.resolve(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
            assert_eq!(
                observe(|| excluding.admit_value(&decoded)),
                (Err(ValueAdmissionError::Refused(refusal)), 1, 0, 0)
            );
        } else {
            for roster in [&full, &excluding] {
                assert_eq!(observe(|| roster.admit_value(&decoded)), (Err(ValueAdmissionError::InvalidValue), 0, 0, 0));
            }
        }
    }

    // Only the classification of the wait asks the engine. The identity of the row needs none of its answers.
    // The retained original does not resolve a new roster handle or inspect a portable profile.
    assert_eq!(observe(|| focus.matches_original(&source, &original)), (true, 0, 1, 0));
    let mut wrong_row = original;
    let TelemetryRecord::Activity(row) = &mut wrong_row.record else { panic!("expected an Activity original") };
    row.wait.as_mut().unwrap().native_type = Some("SOS_SCHEDULER_YIELD".into());
    assert_eq!(observe(|| focus.matches_original(&source, &wrong_row)), (false, 0, 0, 0));

    let mut unsupported = focus;
    let original_with_other_wait = ExportedRecord::new_in(
        &source,
        &wrong_row.capture,
        wrong_row.record,
        full.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let receipt = DiagnosticEvidenceRef::from_export(
        &source,
        &unsupported.basis.manifest_sha256,
        &original_with_other_wait,
        unsupported.basis.row_ordinal,
    )
    .unwrap();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) =
        &mut unsupported.prerequisite
    else {
        panic!("expected an output-wait prerequisite");
    };
    let TelemetryRecord::Activity(row) = &original_with_other_wait.record else { panic!("expected an Activity row") };
    request.parent = receipt.clone();
    request.original = row.as_ref().clone();
    *unsupported.basis = receipt;
    assert!(unsupported.is_valid());
    assert_eq!(observe(|| unsupported.matches_original(&source, &original_with_other_wait)), (false, 0, 1, 0));
}

/// A server names a locked row by a hash of its key. With a key that covers it, everybody could test a guess of the row.
#[test]
fn a_questions_key_says_which_request_asked_and_nothing_about_the_row_that_it_waits_for() {
    const ROWS: &str = "KEY: 5:72057594043432960";
    let asked = |sequence, hash: &str| {
        let (_, mut focus, ..) = output_stage(sequence);
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) =
            &mut focus.prerequisite
        else {
            panic!("expected an output-wait prerequisite");
        };
        request.original.wait.as_mut().unwrap().identified_resources = vec![ObservedWaitResource {
            kind: WaitResourceKind::DataLock,
            native: NativeIdentity::withheld(ROWS, format!("{ROWS} ({hash})")),
        }];
        focus
    };
    let (one, other_row) = (asked(1, "8194443284a0"), asked(1, "61a06abd401c"));
    assert_eq!(one.key().unwrap(), other_row.key().unwrap());
    assert!(one != other_row, "whoever compares the questions themselves still tells them apart");
    let proof = |focus: &SourceReadFocus| culprit_protocol::capture_digest(focus).unwrap();
    assert_ne!(proof(&one), proof(&other_row));
    let other_request = asked(2, "8194443284a0");
    assert_ne!(one.key().unwrap(), other_request.key().unwrap(), "a poll shows a request once, with what it waits for");
}

#[test]
fn a_stage_with_the_same_engine_still_needs_its_own_episode_and_original() {
    use culprit_model::ValueAdmissionError;
    use culprit_model::lookup_observer::observe_policy as observe;

    let (mut first, _, _, _) = output_stage(1);
    let (second, _, _, _) = output_stage(2);
    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    assert_eq!(first.scope.target, second.scope.target);
    assert_ne!(first.first, second.first);
    for candidate in [&first, &second] {
        assert_eq!(observe(|| full.admit_value(candidate)), (Ok(()), 1, 1, 0));
    }
    let refusal = excluding.resolve(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
    assert_eq!(observe(|| excluding.admit_value(&first)), (Err(ValueAdmissionError::Refused(refusal)), 1, 0, 0));

    first.source_reads = second.into_history().source_reads;
    for roster in [&full, &excluding] {
        assert_eq!(observe(|| roster.admit_value(&first)), (Err(ValueAdmissionError::InvalidValue), 0, 0, 0));
    }
}

#[test]
fn another_replica_cannot_recover_or_revise_the_original_members_episode() {
    let original = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![lock_wait_actor()]), None);
    let empty_other = local_frame(2, partition(Some("member-b"), Some("start")), vec![]);
    let independent = observe(&empty_other, Some(&original.checkpoint));
    assert!(independent.revisions.is_empty());
    assert_eq!(independent.checkpoint.episodes, original.checkpoint.episodes);
    let same_member = local_frame(3, partition(Some("member-a"), Some("start")), vec![]);
    let recovered = observe(&same_member, Some(&independent.checkpoint));
    assert!(recovered.revisions.iter().any(|revision| revision.episode.lifecycle == DiagnosticLifecycle::Resolved));
}

#[test]
fn restarted_member_makes_only_its_own_old_generation_uncertain() {
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start-a")), vec![actor()]), None);
    let other =
        observe(&local_frame(2, partition(Some("member-b"), Some("start-b")), vec![actor()]), Some(&first.checkpoint));
    let restarted =
        observe(&local_frame(3, partition(Some("member-a"), Some("new-start")), vec![]), Some(&other.checkpoint));
    assert_eq!(restarted.revisions.len(), 1);
    let affected = &restarted.revisions[0].episode;
    assert_eq!(affected.id, first.checkpoint.episodes[0].id);
    assert_eq!(affected.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(affected.recovery.is_none());
    let member_b = other.checkpoint.episodes.iter().find(|episode| episode.id != affected.id).unwrap();
    assert!(restarted.checkpoint.episodes.contains(member_b));
}

/// The first poll of a new process of the first member, which says that its server was started at this second.
fn poll_after_restart(
    started: &str,
    rows: Vec<ActivityObservation>,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let mut frame = local_frame(3, partition(Some("member-a"), Some("new-start")), rows);
    let SourceObservation::Activity { snapshot, .. } = &mut frame.0.observation else { panic!("a poll") };
    let started = UtcInstant::parse(&format!("2020-01-01T00:{started}Z")).unwrap();
    snapshot.coverage = snapshot.coverage.clone().with_server_start(Some(started));
    frame
}

#[test]
fn the_first_poll_of_a_new_process_ends_what_lived_in_the_old_one() {
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![actor()]), None);
    let opened = &first.checkpoint.episodes[0];
    let poll = poll_after_restart("02:10", vec![]);
    let next = observe(&poll, Some(&first.checkpoint));
    let [revision] = next.revisions.as_slice() else { panic!("one incident ended") };
    let ended = &revision.episode;
    assert_eq!((&ended.id, ended.lifecycle), (&opened.id, DiagnosticLifecycle::Resolved));
    let Some(proof @ DiagnosticRecoveryProof::ServerRestarted { at, .. }) = &ended.recovery else {
        panic!("the restart is what ended it")
    };
    assert_eq!(at.as_str(), UtcInstant::parse("2020-01-01T00:02:10Z").unwrap().as_str());
    assert_eq!(ended.issue, Some(DiagnosticAnalysisIssue::NativeContextGone), "nobody can ask the old process");
    assert!(ended.matches_recovery_header(proof, &poll.0, &poll.1, None), "whoever stores it comes to the same result");
    let mut other = poll.0.clone();
    other.partition = partition(Some("member-b"), Some("new-start"));
    assert!(!ended.matches_recovery_header(proof, &other, &poll.1, None));
}

#[test]
fn the_same_trouble_in_the_new_process_is_another_incident() {
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![actor()]), None);
    let opened = &first.checkpoint.episodes[0];
    let next = observe(&poll_after_restart("02:10", vec![actor()]), Some(&first.checkpoint));
    let of = |lifecycle| next.revisions.iter().find(|revision| revision.episode.lifecycle == lifecycle).unwrap();
    assert_eq!(next.revisions.len(), 2);
    assert_eq!(of(DiagnosticLifecycle::Resolved).episode.id, opened.id);
    assert_ne!(of(DiagnosticLifecycle::Active).episode.id, opened.id);
}

/// The poll of the copy of a database that takes its writes, whose server was started long before. `minute` is the time by
/// the clock of that copy, and `sequence` the place among the reads of the collector.
fn poll_of_writer(
    (minute, sequence): (u64, u64),
    member: &str,
    rows: Vec<ActivityObservation>,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let partition = partition(Some(member), Some(&format!("start of {member}")));
    let mut frame = local_frame_at(minute, sequence, partition, rows);
    let SourceObservation::Activity { snapshot, .. } = &mut frame.0.observation else { panic!("a poll") };
    let started = UtcInstant::parse("2019-12-01T00:00:00Z").unwrap();
    snapshot.coverage = snapshot.coverage.clone().with_server_start(Some(started)).from_only_writer(true);
    frame
}

#[test]
fn the_first_poll_of_the_copy_that_took_over_ends_what_lived_in_the_one_before() {
    let first = observe(&poll_of_writer((1, 1), "member-a", vec![actor()]), None);
    let poll = poll_of_writer((3, 3), "member-b", vec![actor()]);
    let next = observe(&poll, Some(&first.checkpoint));
    let of = |lifecycle| next.revisions.iter().find(|revision| revision.episode.lifecycle == lifecycle).unwrap();
    let (ended, goes_on) = (&of(DiagnosticLifecycle::Resolved).episode, &of(DiagnosticLifecycle::Active).episode);
    assert_eq!((next.revisions.len(), &ended.id), (2, &first.checkpoint.episodes[0].id));
    assert_ne!(goes_on.id, ended.id, "what the new copy shows is its own");
    let Some(proof @ DiagnosticRecoveryProof::AnotherCopyTookOver { observed_at, .. }) = &ended.recovery else {
        panic!("the copy that took over is what ended it")
    };
    assert_eq!(observed_at.as_str(), UtcInstant::parse("2020-01-01T00:03:00Z").unwrap().as_str());
    assert!(ended.matches_recovery_header(proof, &poll.0, &poll.1, None), "whoever stores it comes to the same result");
    let mut read_only = poll.0.clone();
    let SourceObservation::Activity { snapshot, .. } = &mut read_only.observation else { panic!("a poll") };
    snapshot.coverage.only_writer = false;
    assert!(!ended.matches_recovery_header(proof, &read_only, &poll.1, None));
}

/// The clock of the new copy is behind that of the other one. The collector read it later all the same.
#[test]
fn a_copy_with_a_slow_clock_ends_what_the_collector_saw_in_the_other_one_before() {
    let first = observe(&poll_of_writer((9, 1), "member-a", vec![actor()]), None);
    let poll = poll_of_writer((3, 2), "member-b", vec![]);
    let next = observe(&poll, Some(&first.checkpoint));
    let [revision] = next.revisions.as_slice() else { panic!("one incident ended") };
    let ended = &revision.episode;
    assert_eq!((&ended.id, ended.lifecycle), (&first.checkpoint.episodes[0].id, DiagnosticLifecycle::Resolved));
    let proof = ended.recovery.as_ref().unwrap();
    assert!(matches!(proof, DiagnosticRecoveryProof::AnotherCopyTookOver { .. }));
    assert!(ended.matches_recovery_header(proof, &poll.0, &poll.1, None));
}

/// The database was in the other copy between the two polls, and nobody saw that.
#[test]
fn a_failover_there_and_back_ends_only_what_the_poll_no_longer_shows() {
    let first = observe(&poll_of_writer((1, 1), "member-a", vec![actor()]), None);
    let id = &first.checkpoint.episodes[0].id;
    let goes_on = observe(&poll_of_writer((3, 2), "member-a", vec![actor()]), Some(&first.checkpoint));
    assert_eq!(goes_on.checkpoint.episodes.iter().map(|one| &one.id).collect::<Vec<_>>(), [id]);
    let without_it = poll_of_writer((3, 2), "member-a", vec![]);
    assert!(observe(&without_it, Some(&first.checkpoint)).revisions.is_empty(), "a page isn't quiet after one poll");
    let gone = observe(&without_it, Some(&after_fifteen_quiet_minutes(&first.checkpoint)));
    let [revision] = gone.revisions.as_slice() else { panic!("one incident ended") };
    let recovery = &revision.episode.recovery;
    assert!(matches!(recovery, Some(DiagnosticRecoveryProof::CompleteScope { .. })), "{recovery:?}");
}

/// Two names of one process, for example when a clock was set. The incident was seen after this start.
#[test]
fn a_start_before_the_incident_was_seen_last_ends_nothing() {
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![actor()]), None);
    let next = observe(&poll_after_restart("00:30", vec![]), Some(&first.checkpoint));
    let [revision] = next.revisions.as_slice() else { panic!("one incident") };
    assert_eq!((revision.episode.lifecycle, &revision.episode.recovery), (DiagnosticLifecycle::Uncertain, &None));
}

/// It waits for the lock of a transaction without a session. SQL Server names a lost distributed one by the number -2.
fn behind_transaction(id: &str, native_id: &str, owner: TransactionWaitOwner) -> ActivityObservation {
    waiter(id, Some(ActivityWaitOwner::Transaction { native_id: native_id.into(), owner }), 1_000)
}

/// Such a transaction is on the disk, and its locks come back with it.
#[test]
fn a_wait_for_a_transaction_without_a_session_goes_on_over_a_restart_until_nobody_waits() {
    let behind = |id| behind_transaction(id, "-2", TransactionWaitOwner::Orphaned);
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![behind("60")]), None);
    let [opened] = first.checkpoint.episodes.as_slice() else { panic!("one incident") };

    let poll = poll_after_restart("02:10", vec![behind("70")]);
    let next = observe(&poll, Some(&first.checkpoint));
    let [goes_on] = next.checkpoint.episodes.as_slice() else { panic!("the same incident") };
    assert_eq!((&goes_on.id, goes_on.lifecycle), (&opened.id, DiagnosticLifecycle::Active));
    let [(_, question)] = next.focuses.as_slice() else { panic!("the new process is asked") };
    let DiagnosticFocus::Blocking { focus, .. } = question else { panic!("who has the lock") };
    assert_eq!((focus.original.key.session.id.as_str(), focus.epoch.as_deref()), ("70", Some("new-start")));
    assert!(goes_on.matches_focus(question) && focus.matches_parent(&poll.0, &poll.2[0].1, &poll.2[0].0));

    let poll = poll_after_restart("02:10", vec![]);
    let next = observe(&poll, Some(&first.checkpoint));
    let [revision] = next.revisions.as_slice() else { panic!("one incident ended") };
    let ended = &revision.episode;
    assert_eq!((&ended.id, ended.lifecycle), (&opened.id, DiagnosticLifecycle::Resolved));
    let proof = ended.recovery.as_ref().unwrap();
    assert!(matches!(proof, DiagnosticRecoveryProof::CompleteScope { .. }), "nobody waits any more: {proof:?}");
    assert!(ended.matches_recovery_header(proof, &poll.0, &poll.1, None), "whoever stores it comes to the same result");
}

/// The incident is then about the request that waited, and that one is gone.
#[test]
fn a_wait_for_a_transaction_that_nobody_could_name_ends_with_the_restart() {
    let behind = behind_transaction("60", "0", TransactionWaitOwner::Prepared);
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![behind]), None);
    let next = observe(&poll_after_restart("02:10", vec![]), Some(&first.checkpoint));
    let [revision] = next.revisions.as_slice() else { panic!("one incident ended") };
    assert!(matches!(revision.episode.recovery, Some(DiagnosticRecoveryProof::ServerRestarted { .. })));
}

#[test]
fn a_poll_opens_a_session_incident_exactly_when_its_partition_names_no_gap() {
    for (member, epoch, gap) in [
        (Some("member-a"), Some("start"), None),
        (Some("member-a"), None, Some(MissingIdentity::Epoch)),
        (None, Some("start"), Some(MissingIdentity::Member)),
        (None, None, Some(MissingIdentity::Member)),
    ] {
        let partition = partition(member, epoch);
        assert_eq!(partition.continuity_gap(), gap);
        let update = observe(&local_frame(1, partition, vec![actor()]), None);
        assert_eq!(update.checkpoint.episodes.is_empty(), gap.is_some(), "{gap:?}");
    }
}

#[test]
fn repeated_unknown_local_positive_points_keep_checkpoint_progress_without_unresolvable_episode_growth() {
    let known = observe(&local_frame(1, partition(Some("known-member"), Some("start")), vec![actor()]), None);
    let mut checkpoint = known.checkpoint;
    for sequence in 2..32 {
        let capture = local_frame(sequence, partition(None, None), vec![actor()]);
        let original = capture.2[0].1.clone();
        let update = observe(&capture, Some(&checkpoint));
        assert!(update.revisions.is_empty());
        assert!(update.focuses.is_empty());
        assert_eq!(update.checkpoint.episodes, checkpoint.episodes);
        assert_eq!(update.checkpoint.input, capture.1);
        assert_ne!(update.checkpoint.input, checkpoint.input);
        assert_eq!(capture.2[0].1, original, "the original positive native point remains intact");
        checkpoint = update.checkpoint;
    }
    assert_eq!(checkpoint.episodes.len(), 1, "unknown points cannot fill the bounded working set");
}

#[test]
fn native_focus_binds_member_generation_and_original_role_without_making_role_a_member_identity() {
    let original = local_frame(1, partition(Some("member-a"), Some("start")), vec![actor()]);
    let update = observe(&original, None);
    let focus = &update.focuses[0].1.page_wait().unwrap().clone();
    assert_eq!(focus.participant().partition, original.0.partition);
    assert_eq!(focus.participant().database_writable, Some(true));
    assert!(focus.matches_parent(&original.0, &original.2[0].1, &original.2[0].0));
    let mut role_changed = original.0.clone();
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut role_changed.observation
    else {
        panic!()
    };
    native.database_writable = Some(false);
    assert_eq!(original.0.captured_range().unwrap().scope_id, role_changed.captured_range().unwrap().scope_id);
    assert!(!focus.matches_parent(&role_changed, &original.2[0].1, &original.2[0].0));
    let other = local_frame(1, partition(Some("member-b"), Some("start")), vec![actor()]);
    assert!(!focus.matches_parent(&other.0, &other.2[0].1, &other.2[0].0));
    let restarted = local_frame(1, partition(Some("member-a"), Some("new-start")), vec![actor()]);
    assert!(!focus.matches_parent(&restarted.0, &restarted.2[0].1, &restarted.2[0].0));
}
