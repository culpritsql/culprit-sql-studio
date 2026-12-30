use super::{DiagnosticReport, DiagnosticRevision, NativeRecordIdentity, digest, episode, reference};

const ANALYZED_AT: &str = "2026-11-14T08:03:00Z";

fn revision_with_distinct_observations() -> DiagnosticRevision {
    let before = episode();
    let mut next = before.clone();
    next.latest = reference("latest");
    next.peak = Some(reference("peak"));
    next.last_seen_at = culprit_model::UtcInstant::parse("2026-11-14T08:02:00Z").unwrap();
    DiagnosticRevision::between(Some(&before), next, ANALYZED_AT).unwrap().unwrap()
}

fn replay(mut revision: DiagnosticRevision) -> DiagnosticRevision {
    // Exercise membership independently of an obsolete digest.
    revision.id = revision.expected_id().unwrap();
    serde_json::from_slice(&serde_json::to_vec(&revision).unwrap()).unwrap()
}

#[test]
fn the_first_and_peak_observations_cannot_replace_the_latest_revision_input() {
    let mut revision = revision_with_distinct_observations();
    revision.inputs = vec![revision.episode.first.clone(), revision.episode.peak.clone().unwrap()];
    let restored = replay(revision);
    assert!(restored.episode.is_valid());
    assert!(!restored.is_valid());
    assert!(restored.referenced_evidence().is_err());
}

#[test]
fn the_revision_requires_the_exact_latest_row_and_native_scope() {
    let revision = revision_with_distinct_observations();
    let mut another_row = revision.episode.latest.clone();
    another_row.row_ordinal += 1;
    let mut foreign_scope = revision.episode.latest.clone();
    foreign_scope.source_scope_id = digest(b"other native scope");
    for substitute in [another_row, foreign_scope] {
        assert!(substitute.is_valid());
        let mut changed = revision.clone();
        changed.inputs = vec![substitute];
        assert!(!replay(changed).is_valid());
    }
}

#[test]
fn revision_roles_can_repeat_an_original_but_cannot_disagree_on_its_payload_or_manifest() {
    let mut revision = revision_with_distinct_observations();
    revision.episode.peak = Some(revision.episode.first.clone());
    revision.inputs.push(revision.episode.first.clone());
    let saved = replay(revision);
    assert!(saved.is_valid());
    assert!(saved.referenced_evidence().is_ok());

    let mut replaced = saved.clone();
    replaced.episode.peak.as_mut().unwrap().payload_sha256 = digest(b"a different row at the same position").into();
    let restored = replay(replaced);
    assert!(!restored.is_valid());
    assert!(restored.referenced_evidence().is_err());

    let mut supplemental = saved;
    supplemental.inputs[1].manifest_sha256 = digest(b"a conflicting capture manifest").into();
    assert!(supplemental.inputs[1].is_valid());
    let restored = replay(supplemental);
    assert!(!restored.is_valid());
    assert!(restored.referenced_evidence().is_err());
}

#[test]
fn checkpoints_and_parts_reconcile_original_roles_before_restoring_an_episode() {
    use crate::telemetry::{DiagnosticCheckpoint, DiagnosticCheckpointPart};

    let mut episode = revision_with_distinct_observations().episode;
    episode.peak = Some(episode.first.clone());
    let saved = DiagnosticCheckpoint {
        controller_version: 1,
        target: episode.scope.target.clone(),
        input: episode.latest.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode],
    };
    let part = |checkpoint: &DiagnosticCheckpoint| {
        let mut part = DiagnosticCheckpointPart {
            id: String::new(),
            controller_version: checkpoint.controller_version,
            target: checkpoint.target.clone(),
            input: checkpoint.input.clone(),
            part: 0,
            parts: 1,
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: checkpoint.episodes.clone(),
        };
        part.id = part.expected_id().unwrap();
        part
    };
    assert!(saved.is_valid());
    assert_eq!(DiagnosticCheckpointPart::assemble(vec![part(&saved)]).unwrap(), saved);

    let mut unchanged = saved.clone();
    unchanged.input = reference("another-capture").capture_ref();
    assert!(unchanged.is_valid(), "a fresh checkpoint can retain an earlier episode");

    for conflict in ["row", "manifest", "scope"] {
        let mut changed = saved.clone();
        match conflict {
            "row" => changed.episodes[0].peak.as_mut().unwrap().payload_sha256 = digest(b"other body").into(),
            "manifest" => changed.input.manifest_sha256 = digest(b"other manifest").into(),
            _ => changed.input.source_scope_id = digest(b"other source scope"),
        }
        let restored: DiagnosticCheckpoint = serde_json::from_slice(&serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(restored.input.is_valid());
        assert!(restored.episodes[0].is_valid());
        assert!(!restored.is_valid(), "{conflict}");
        assert!(restored.key().is_err(), "{conflict}");
        let piece = part(&restored);
        assert!(!piece.is_valid(), "{conflict}");
        assert!(DiagnosticCheckpointPart::assemble(vec![piece]).is_err(), "{conflict}");
    }
}

#[test]
fn supplemental_receipts_preserve_recorded_order_but_must_be_unique_and_canonical() {
    let mut revision = revision_with_distinct_observations();
    assert_eq!(revision.inputs, std::slice::from_ref(&revision.episode.latest));
    revision.inputs.insert(0, revision.episode.first.clone());
    revision.inputs.push(reference("supplemental"));
    let restored = replay(revision);
    assert!(restored.is_valid());
    let mut reversed = restored.clone();
    reversed.inputs.reverse();
    let reversed = replay(reversed);
    assert!(reversed.is_valid());
    assert_ne!(restored.id, reversed.id, "input order is part of the saved digest");

    let mut duplicate = restored.clone();
    duplicate.inputs.push(duplicate.episode.first.clone());
    assert!(!replay(duplicate).is_valid());
    let mut malformed = restored;
    malformed.inputs[0].batch_id = digest(b"not the capture batch");
    assert!(!replay(malformed).is_valid());
}

#[test]
fn report_and_revision_inputs_cannot_reassign_a_capture_position_or_record() {
    let revision = revision_with_distinct_observations();
    let observation = revision.episode.latest.clone();
    let mut participant = observation.clone();
    let NativeRecordIdentity::Activity(actor) = &mut participant.native_key else { panic!() };
    actor.session.id = "43".into();
    participant.row_ordinal += 1;
    participant.record_id = digest(b"other member").into();
    participant.payload_sha256 = digest(b"other payload").into();

    let admitted = |peer, expected| {
        let report = DiagnosticReport::Blocking { observation: observation.clone(), participants: vec![peer] };
        let mut revision = revision.clone();
        revision.inputs = report.references().cloned().collect();
        assert_eq!(revision.inputs.len(), 2);
        assert!(revision.inputs.iter().all(|input| input.is_valid()));
        assert_eq!(report.is_valid(), expected);
        assert_eq!(replay(revision).is_valid(), expected);
    };
    admitted(participant.clone(), true);

    let mut shifted = participant.clone();
    shifted.row_ordinal = observation.row_ordinal;
    admitted(shifted, false);

    let mut different_manifest = participant.clone();
    different_manifest.manifest_sha256 = digest(b"another manifest").into();
    admitted(different_manifest, false);

    let mut reassigned = participant;
    reassigned.record_id = observation.record_id.clone();
    admitted(reassigned, false);
}

#[test]
fn native_revision_transitions_are_idempotent_and_reject_counter_overflow() {
    let mut before = episode();
    assert!(DiagnosticRevision::between(Some(&before), before.clone(), ANALYZED_AT).unwrap().is_none());
    before.revision = u64::MAX.to_string().parse().unwrap();
    assert!(before.is_valid());
    let mut next = before.clone();
    next.latest = reference("later");
    assert!(DiagnosticRevision::between(Some(&before), next, ANALYZED_AT).is_err());
}
