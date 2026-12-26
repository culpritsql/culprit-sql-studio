//! Exercise scheduling against canonical first and later source captures, independent of collector wall time.
use super::{
    DiagnosticAnalysisIssue, SourceReadAnswer, SourceReadPrerequisite, SourceReadStageState, SourceReadStages,
    fixture::{continuation, fresh, trial},
};
use culprit_model::SourceState;
use culprit_postgres_knowledge::transaction_metadata::{PostgresAnswer, prerequisite::PostgresPrerequisite};
use culprit_protocol::{CollectionStop, DiagnosticLifecycle};

#[test]
fn the_supplied_cooldown_starts_at_the_end_of_the_first_native_observation() {
    let trial = trial();
    assert_eq!(trial.answer.result_context.observed_until, "2020-01-01T12:00:04Z");
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    assert!(focus.continuation_due(&episode, 66));
    assert!(!focus.continuation_due(&episode, 67));
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:09.999999Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    assert!(!focus.continuation_due(&episode, 66));
    assert!(focus.continuation_due(&episode, 65));
}

#[test]
fn stale_or_changed_roles_never_qualify_even_without_a_cooldown() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    for (observed_at, writable) in [
        ("2020-01-01T12:00:03Z", Some(true)),
        ("2020-01-01T12:00:04Z", Some(true)),
        ("2020-01-01T12:01:10Z", Some(false)),
        ("2020-01-01T12:01:10Z", None),
    ] {
        let mut changed = focus.clone();
        let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
            continuation,
        }) = &mut changed.prerequisite
        else {
            panic!()
        };
        continuation.request.original_observed_at = observed_at.into();
        continuation.request.database_writable = writable;
        assert!(!changed.continuation_due(&episode, 0));
    }
}

#[test]
fn the_initial_metadata_prerequisite_must_name_the_activity_receipt_request() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let next = continuation(&episode, &source, &row, &reference);
    let mut first = episode.source_reads.get(next.question).unwrap().focus.clone();
    assert!(first.is_valid());
    let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataWait { key, .. }) =
        &mut first.prerequisite
    else {
        unreachable!()
    };
    key.request.as_mut().unwrap().generation.push('1');
    assert!(key.is_valid());
    assert!(!first.is_valid());
}

#[test]
fn restored_metadata_stages_require_one_statement_across_both_observations() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let first = episode.source_reads.get(focus.question).unwrap().clone();
    let next = crate::telemetry::SourceReadStage::new(focus, SourceReadStageState::Pending);
    assert!(SourceReadStages::from_stages(vec![first.clone(), next.clone()]).is_ok());
    let mut changed = first;
    let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataWait {
        statement_identity,
        ..
    }) = &mut changed.focus.prerequisite
    else {
        unreachable!()
    };
    *statement_identity = culprit_model::NativeIdentity::new("other-statement");
    assert!(changed.is_valid(), "each isolated stage has a valid shape");
    assert!(SourceReadStages::from_stages(vec![changed.clone(), next.clone()]).is_err());
    let mut restored = SourceReadStages::from_stages(vec![changed]).unwrap();
    assert!(restored.enroll(next, DiagnosticLifecycle::Active).is_err());
    assert_eq!(restored.len(), 1);
}

#[test]
fn a_continuation_can_only_name_the_single_metadata_point() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let mut focus = continuation(&episode, &source, &row, &reference);
    let SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
        continuation,
    }) = &mut focus.prerequisite
    else {
        panic!()
    };
    continuation.previous.row_ordinal = 1;
    assert!(!focus.is_valid());
    assert!(!focus.continuation_due(&episode, 0));
}

#[test]
fn failed_continuation_enrollment_cannot_leave_an_orphan() {
    let trial = trial();
    let (episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let pending = crate::telemetry::SourceReadStage::new(focus, SourceReadStageState::Pending);
    assert!(pending.is_valid());
    let mut empty = SourceReadStages::new();
    assert!(!empty.needs_admission(&pending.focus, DiagnosticLifecycle::Active));
    assert!(empty.enroll(pending.clone(), DiagnosticLifecycle::Active).is_err());
    assert!(empty.is_empty());
    assert!(empty.is_valid());

    let mut with_first = episode.into_history().source_reads;
    assert!(with_first.needs_admission(&pending.focus, DiagnosticLifecycle::Active));
    with_first.enroll(pending, DiagnosticLifecycle::Active).unwrap();
    assert!(with_first.is_valid());
    assert_eq!(with_first.len(), 2);

    // Restoration can prove the pair only after receiving both rows in either order.
    let reversed = with_first.iter().rev().collect::<Vec<_>>();
    let restored: SourceReadStages = serde_json::from_slice(&serde_json::to_vec(&reversed).unwrap()).unwrap();
    assert_eq!(restored, with_first);
}

#[test]
fn a_partial_first_read_requires_its_exact_point_and_a_cancelled_read_cannot_continue() {
    let trial = trial();
    let (mut episode, source, row, reference) = fresh(&trial, "2020-01-01T12:01:10Z", 3);
    let focus = continuation(&episode, &source, &row, &reference);
    let mut first = episode.source_reads.get(focus.question).unwrap().clone();
    let mut answer = trial.answer;
    answer.source_state = SourceState::Partial;
    for has_point in [true, false] {
        if !has_point {
            answer.observation = None;
            answer.request_end = None;
            answer.overflowed_backends.clear();
        }
        assert!(answer.is_valid());
        first.state = SourceReadStageState::Answered {
            answer: Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(answer.clone())))),
        };
        episode.source_reads = SourceReadStages::from_stages(vec![first.clone()]).unwrap();
        assert_eq!(focus.continuation_due(&episode, 0), has_point);
    }
    for stop in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        first.state = SourceReadStageState::Stopped {
            issue: DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: Some(stop) },
        };
        episode.source_reads = SourceReadStages::from_stages(vec![first.clone()]).unwrap();
        assert!(!focus.continuation_due(&episode, 0));
    }
}
