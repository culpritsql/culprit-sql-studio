//! One capture of a server's log of events with one deadlock.
use culprit_core::telemetry::{CollectionDescription, SourceObservation, TelemetryRecord};
use culprit_model::{
    SourceContinuity,
    deadlock::{DeadlockPattern, DeadlockProcess},
    plan::digest,
};
use culprit_protocol::{DeadlockEvent, EventHistoryDescription, SourcePartition};

pub fn deadlock(statement: String) -> (CollectionDescription, TelemetryRecord) {
    let (base, _) = super::cleanup::cleanup_evidence(super::cleanup::CleanupCase::LocalLoggedGenerator);
    let (from, until) = ("2020-01-01T11:55:00Z", "2020-01-01T11:56:00Z");
    let source = CollectionDescription {
        target: base.target,
        partition: SourcePartition::Target,
        source: culprit_model::coverage::sources::DEADLOCKS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::event_history(EventHistoryDescription {
            from: from.into(),
            until: until.into(),
            observed_at: "2020-01-01T12:00:00Z".into(),
            retained_from: Some(from.into()),
            history_complete: true,
            read_until: None,
            next: None,
            unavailable_error: None,
        }),
    };
    let process = DeadlockProcess { id: "p1".into(), victim: true, statement: Some(statement), ..Default::default() };
    let event = DeadlockEvent {
        position: digest(b"native position"),
        file_id: digest(b"native file"),
        file_offset: "0".into(),
        graph_ordinal: 0,
        // With nine digits, as every reader of SQL Server's events writes it.
        at: "2020-01-01T11:55:30.000000000Z".into(),
        processes: vec![process],
        resources: vec![],
        pattern: DeadlockPattern::Cycle,
    };
    (source, TelemetryRecord::Deadlock(event))
}
