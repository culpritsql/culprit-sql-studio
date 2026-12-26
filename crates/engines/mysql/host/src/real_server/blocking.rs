use super::progress::focus_from_frame;
use crate::captures::bind_mysql_frozen;
use culprit_core::{blocking::metadata_queue, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, source_question::MysqlQuestion};
use culprit_mysql_provider::native_test_support::acquire_blocking_fixture;
use culprit_protocol::NativeReadContext;
use culprit_protocol::{CollectionBudget, CollectionSubject};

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
        assert_eq!(proof.candidates[0].pending_exclusive[0].actor.session.id, "3");
        assert_eq!(proof.candidates[0].granted_holders[0].actor.session.id, "2");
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
