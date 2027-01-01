use crate::mysql::captures::{bind_mysql_current_request, bind_mysql_frozen, bind_mysql_progress};
use culprit_core::telemetry::*;
use culprit_model::{CaptureIdentity, CaptureRevision, error_detail::CollectionStop, plan::digest};
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, reads::ReadRow, request_work::MysqlProgress};
use culprit_mysql_provider::native_test_support::acquire_current_request_fixture;
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef};

pub(super) fn focus_from_frame(
    original: Box<culprit_protocol::activity::ActivityFrame<culprit_mysql_knowledge::activity::MysqlActivityPoint>>,
) -> (CollectionDescription, ActivityRequestFocus) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let frame = bind_mysql_frozen(FrozenCapture::Activity(original), &request).unwrap();
    let [TelemetryRecord::Activity(actor)] = frame.records.as_slice() else { panic!("native activity original") };
    let description = &frame.description;
    let snapshot = description.observation.activity().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_mysql_knowledge::ID).unwrap();
    let capture = CaptureIdentity {
        observation_id: "original-current-request".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"current-request-parent"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported =
        ExportedRecord::new_in(description, &capture, TelemetryRecord::Activity(actor.clone()), owner).unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(description, &digest(b"current request original manifest"), &exported, 0)
            .unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: description.target.clone(),
        partition: description.partition.clone(),
        database_writable: snapshot.database_writable,
        source: description.source.clone(),
        epoch: snapshot.epoch.clone(),
        original_observed_at: snapshot.at.clone(),
        statement_identity: actor.statement_identity.clone(),
        original: actor.as_ref().clone(),
    };
    assert!(focus.matches_parent(description, &focus.original, &focus.parent));

    (frame.description, focus)
}

#[tokio::test]
async fn host_binding_rejects_relabeling_a_native_point_to_a_different_original() {
    let (actor_frame, work) = acquire_current_request_fixture().await.unwrap();
    let (_, focus) = focus_from_frame(Box::new(actor_frame));
    let mut different = focus.clone();
    different.original_observed_at = "2026-03-01T00:00:00Z".into();
    let error = bind_mysql_current_request(work.clone(), Some(Box::new(different))).unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, focus.clone()),
        budget: CollectionBudget::default(),
    };
    let frozen = bind_mysql_frozen(FrozenCapture::CurrentRequest(Box::new(work)), &request).unwrap();
    assert!(frozen.description.matches_request(&request).is_ok());
    let [TelemetryRecord::Operational(record)] = frozen.records.as_slice() else { panic!("one native request point") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(point),
    )) = &record.body
    else {
        panic!("native request work")
    };
    assert!(point.is_valid());
    frozen.records[0].validate_retained_native_row(&frozen.description).unwrap();
}

#[test]
fn live_mysql_stage_reports_only_phase_progress() {
    let progress = bind_mysql_progress(MysqlProgress {
        session: "7".into(),
        taken_at: "2020-01-01T06:00:00Z".into(),
        running: Some(true),
        phase: Some("copy to tmp table".into()),
        phase_fraction: Some(0.375),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(progress.phase_fraction, Some(0.375));
    assert!(progress.estimate.is_none() && progress.request_key.is_none());
}
