use super::{DiagnosticRevision, digest, episode, reference};

const ANALYZED_AT: &str = "2026-11-14T08:03:00Z";

fn revision_with_distinct_observations() -> DiagnosticRevision {
    let before = episode();
    let mut next = before.clone();
    next.latest = reference("latest");
    next.peak = Some(reference("peak"));
    next.last_seen_at = "2026-11-14T08:02:00Z".into();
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
fn native_revision_transitions_are_idempotent_and_reject_counter_overflow() {
    let mut before = episode();
    assert!(DiagnosticRevision::between(Some(&before), before.clone(), ANALYZED_AT).unwrap().is_none());
    before.revision = u64::MAX.to_string();
    assert!(before.is_valid());
    let mut next = before.clone();
    next.latest = reference("later");
    assert!(DiagnosticRevision::between(Some(&before), next, ANALYZED_AT).is_err());
}
