use super::{
    ActivityObservation, CollectionDescription, DiagnosticAnalysisIssue, DiagnosticCaptureRef, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof, DiagnosticSignal, ExportedRecord,
    NativeIdentity, SourceObservation, SourcePartition, TelemetryRecord, actor, frame, lock_wait_actor, observe,
};
use crate::telemetry::{MssqlPrerequisite, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion};
use culprit_model::{SharedResourceIdentity, SharedResourceKind, UtcInstant};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::collector_fleet::MissingIdentity;

fn partition(member: Option<&str>, epoch: Option<&str>) -> SourcePartition {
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
    let roster = culprit_portable_roster::builtin_roster();
    let qualified = partition.is_qualified();
    let mut frame = frame(sequence, rows, qualified);
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut frame.0.observation else {
        panic!()
    };
    native.epoch = partition.native_epoch().map(str::to_owned);
    native.database_writable = Some(true);
    frame.0.partition = partition;
    frame.1.source_scope_id = frame.0.captured_range().unwrap().scope_id;
    for (ordinal, (reference, row)) in frame.2.iter_mut().enumerate() {
        let exported = ExportedRecord::new_in(
            &frame.0,
            &frame.1.capture,
            TelemetryRecord::from(row.clone()),
            crate::test_support::engine(&roster, &frame.0.target.engine()),
        )
        .unwrap();
        *reference =
            DiagnosticEvidenceRef::from_export(&frame.0, &frame.1.manifest_sha256, &exported, ordinal as u32).unwrap();
    }
    frame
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

/// Two names of one process, for example when a clock was set. The incident was seen after this start.
#[test]
fn a_start_before_the_incident_was_seen_last_ends_nothing() {
    let first = observe(&local_frame(1, partition(Some("member-a"), Some("start")), vec![actor()]), None);
    let next = observe(&poll_after_restart("00:30", vec![]), Some(&first.checkpoint));
    let [revision] = next.revisions.as_slice() else { panic!("one incident") };
    assert_eq!((revision.episode.lifecycle, &revision.episode.recovery), (DiagnosticLifecycle::Uncertain, &None));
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
