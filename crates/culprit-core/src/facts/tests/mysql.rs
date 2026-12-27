//! Reopen the same metadata ticket reads as the Workspace capture tests.
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, CollectionDescription, SourceObservation, TelemetryRecord,
    fixture::{cases::MetadataLockContextCase, recorded::metadata_lock_context_evidence},
};

fn tickets(case: MetadataLockContextCase) -> (CollectionDescription, Vec<ActivityObservation>) {
    let (source, records) = metadata_lock_context_evidence(case);
    let rows = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Activity(row) = record else { panic!("a ticket belongs to a session") };
            *row
        })
        .collect();
    (source, rows)
}

#[test]
fn the_read_of_a_metadata_lock_reopens_only_for_its_recorded_waiter_and_cohort() {
    for case in [MetadataLockContextCase::Mysql, MetadataLockContextCase::Mariadb] {
        let (source, rows) = tickets(case);
        assert!(source.observation.covers_request());
        assert!(source.partition_is_consistent());
        let frame = ActivityFrameEvidence::census(&source, &rows, true).unwrap();
        assert!(source.accepts_blocking_frame(&frame));
        let queue = crate::blocking::metadata_queue(&frame).unwrap();
        assert_eq!(queue.candidates.len(), 1);

        let mut stranger = rows.last().unwrap().clone();
        stranger.key.session.id = "704".into();
        assert!(SourceObservation::validate_activity_row(&source, &stranger).is_err());
        let mut changed = source.clone();
        let SourceObservation::Activity { snapshot, .. } = &mut changed.observation else { unreachable!() };
        snapshot.observations -= 1;
        snapshot.native_rows -= 1;
        snapshot.coverage.records -= 1;
        assert!(!changed.observation.covers_request());
        assert!(!changed.accepts_blocking_frame(&frame));
    }
}
