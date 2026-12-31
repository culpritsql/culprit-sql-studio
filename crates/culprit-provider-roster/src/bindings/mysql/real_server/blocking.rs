use super::progress::focus_from_frame;
use crate::mysql::captures::{
    bind_mysql_frozen,
    conflict_losers_tests::{conflict_losers_capture, conflict_losers_question},
    member_log_tests::{member_log_capture, member_log_question},
    replica_writers_tests::{replica_writers_capture, replica_writers_question},
};
use culprit_core::{
    blocking::{NativeLockResource, metadata_queue},
    read_adapter::FrozenObservation,
    telemetry::*,
};
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_mysql_knowledge::{
    facts::MysqlFact,
    frozen_capture::FrozenCapture,
    reads::Flavor,
    source_question::{MysqlPrerequisite, MysqlQuestion},
};
use culprit_mysql_provider::native_test_support::acquire_blocking_fixture;
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_protocol::{NativeReadContext, own_datasets::OwnQuestions};

async fn held_blocking(version: &str, defect: Option<&str>) -> (FrozenCapture, CollectionRequest) {
    let (frame, held) = acquire_blocking_fixture(version, defect).await.unwrap();
    let (description, focus) = focus_from_frame(frame);
    let context = NativeReadContext {
        target: description.target,
        partition: description.partition,
        database_writable: focus.database_writable,
        observed_from: focus.original_observed_at.clone(),
        observed_until: focus.original_observed_at.clone(),
    };
    let focus = SourceReadFocus {
        basis: Box::new(focus.parent.clone()),
        target: focus.target.clone(),
        question: SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
        prerequisite: SourceReadPrerequisite::Mysql(MysqlPrerequisite::ObservedMetadataLockWait {
            request: Box::new(focus),
        }),
    };
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    let declared = culprit_mysql_knowledge::reads::capture::recipes::DECLARED
        .iter()
        .find(|read| read.id == "mysql.metadata-lock-context")
        .unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: declared.bounded(&CollectionBudget::default()),
    };
    request.validate().unwrap();
    (FrozenCapture::Blocking(held), request)
}

/// A case that asks `question`, with what a server answers. A new question doesn't compile until it has one here.
async fn case_of(question: MysqlQuestion, version: &str) -> (FrozenCapture, CollectionRequest) {
    match question {
        MysqlQuestion::MetadataLockContext => held_blocking(version, None).await,
        MysqlQuestion::GroupMemberLog => (member_log_capture("start"), member_log_question()),
        MysqlQuestion::ReplicaWriters => (replica_writers_capture("start"), replica_writers_question()),
        MysqlQuestion::ConflictLosers => {
            let flavor = Flavor::of_version(version);
            (conflict_losers_capture(flavor, "start"), conflict_losers_question(flavor))
        }
    }
}

fn servers_with(question: MysqlQuestion) -> &'static [&'static str] {
    match question {
        MysqlQuestion::MetadataLockContext | MysqlQuestion::ConflictLosers => &["8.4.6", "11.8.9-MariaDB-ubu2404"],
        MysqlQuestion::GroupMemberLog | MysqlQuestion::ReplicaWriters => &["8.4.6"],
    }
}

/// The collector compares what the source says of its answer with the question, and keeps nothing if they differ.
#[tokio::test]
async fn every_question_of_a_case_gets_an_answer_that_the_collector_keeps() {
    for question in <MysqlFact<(), (), ()> as OwnQuestions>::QUESTIONS {
        for version in servers_with(*question) {
            let (capture, request) = case_of(*question, version).await;
            let FrozenObservation { description, records } = bind_mysql_frozen(capture, &request).unwrap();
            description
                .matches_request(&request)
                .unwrap_or_else(|error| panic!("{question:?} on {version}: {error:?}"));
            assert!(description.observation.covers_request(), "{question:?} on {version}");
            assert!(!records.is_empty(), "{question:?} on {version} has no answer");
        }
    }
}

async fn retained_blocking(version: &str, defect: Option<&str>) -> FrozenObservation {
    let (capture, request) = held_blocking(version, defect).await;
    bind_mysql_frozen(capture, &request).unwrap()
}

#[tokio::test]
async fn metadata_binding_cannot_replace_the_native_participant_limit_with_a_different_request() {
    let (capture, mut request) = held_blocking("8.4.6", None).await;
    // The three observed participants fit both budgets. The native ticket
    // lookahead and closure are still evidence of only the original read.
    assert!(request.budget.max_snapshot_rows > 4);
    request.budget.max_snapshot_rows = 4;
    request.budget.page_rows = request.budget.page_rows.min(4);
    request.validate().unwrap();
    assert!(bind_mysql_frozen(capture, &request).is_err());
}

#[tokio::test]
async fn retained_native_metadata_queue_keeps_granted_and_pending_actors_without_inventing_an_edge() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        let captured = retained_blocking(version, None).await;
        let rows = actor_rows(&captured.records);
        let frame = ActivityFrameEvidence::new(&captured.description, &rows, true).unwrap();
        let proof = metadata_queue(&frame).unwrap();
        assert_eq!(frame.rows().count(), 3);
        assert!(proof.issues.contains(&MetadataQueueIssue::PendingBlockerNotExposed));
        assert_eq!(proof.status, MetadataQueueStatus::Unavailable);
        assert!(proof.cascades.is_empty());
        assert_eq!(proof.candidates.len(), 1);
        let NativeLockResource::Mysql(candidate) = &proof.candidates[0] else { panic!() };
        assert_eq!(candidate.pending_exclusive[0].actor.session.id, "3");
        assert_eq!(candidate.granted_holders[0].actor.session.id, "2");
    }
}

#[tokio::test]
async fn incomplete_or_changed_native_tickets_never_create_a_retained_metadata_candidate() {
    for defect in ["event", "ticket", "ended", "prefix", "convert", "resource"] {
        let captured = retained_blocking("8.4.6", Some(defect)).await;
        let rows = actor_rows(&captured.records);
        let frame = ActivityFrameEvidence::new(&captured.description, &rows, true).unwrap();
        let proof = metadata_queue(&frame).unwrap();
        assert!(proof.cascades.is_empty() && proof.candidates.is_empty(), "{defect}");
        assert!(proof.issues.contains(&MetadataQueueIssue::PendingBlockerNotExposed), "{defect}");
    }
}

#[tokio::test]
async fn a_wait_that_was_over_before_the_question_is_a_complete_answer_without_anybody() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        for over in ["idle", "gone"] {
            let captured = retained_blocking(version, Some(over)).await;
            assert!(captured.records.is_empty(), "{version} {over}");
        }
    }
}

fn actor_rows(records: &[TelemetryRecord]) -> Vec<ActivityFrameRow<'_>> {
    records
        .iter()
        .map(|record| {
            let TelemetryRecord::Activity(observation) = record else { panic!("native participant") };
            ActivityFrameRow { observation, reference: None }
        })
        .collect()
}
