//! A connection that waits for a worker has no request yet, so no poll sees it. The recorded read of the queue opens its
//! incident, by the limits of every other wait.
use super::{
    CaptureIdentity, CaptureRevision, CollectionDescription, DatabaseIdentity, DiagnosticCheckpoint,
    DiagnosticEvidenceRef, DiagnosticObservationUpdate, DiagnosticOriginalRow, ExportedRecord, NativeIdentity,
    SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition, StateSnapshotDescription,
    StateSourceCoverage, TelemetryRecord, digest,
};
use crate::telemetry::observe_diagnostic_original;
use culprit_checks::blocking::watched;
use culprit_model::{Counter, MeasurementScope, SharedResourceIdentity, SharedResourceKind, UtcInstant};
use culprit_mssql::operations::queues::{QueueKind, QueueSample};
use culprit_portable_roster::engine_ids::MSSQL;

/// How many wait, and how many milliseconds the longest wait has lasted.
type Waiting = (u64, Option<u64>);
const NOBODY: Waiting = (0, None);

fn queue(of_database: Waiting, without_session: Waiting) -> QueueSample {
    QueueSample {
        kind: QueueKind::WorkerTasks,
        count: Counter::new(of_database.0),
        scope: MeasurementScope::Database,
        unattributed_count: Counter::new(without_session.0),
        unattributed_longest_wait_ms: without_session.1.map(Counter::new),
        longest_wait_ms: of_database.1.map(Counter::new),
        minimum_wait_ms: 100,
    }
}

fn read(minute: u32, queue: QueueSample, before: Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate {
    let at = format!("2020-01-01T12:{minute:02}:00Z");
    let source = CollectionDescription {
        target: DatabaseIdentity::server(MSSQL, "db", "fixture.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("deployment"),
                native: NativeIdentity::new("member"),
            }),
            epoch: Some("startup".into()),
        },
        source: "operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: at.clone(),
            observed_until: at.clone(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(queue.kind.source_id().into(), 1)],
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    // The collector numbers every capture that it keeps.
    let revision =
        CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: (minute + 1).to_string() };
    let row = ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: format!("queue-{minute}"), revision: Some(revision) },
        TelemetryRecord::Operational(crate::Observation::engine_sample(
            queue.kind.source_id(),
            queue.kind.observation_key(),
            crate::facts::MssqlFact::Queue(queue).into(),
        )),
        crate::test_support::engine(&roster, &MSSQL),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(at.as_bytes()), &row, 0).unwrap();
    // The collector hands over every row of the read, also one that says that nobody waits.
    let rows = [DiagnosticOriginalRow { reference: &reference, record: &row.record }];
    observe_diagnostic_original(&source, &reference.capture_ref(), &rows, before, &[], &at).unwrap()
}

/// The incidents after each read, every five minutes, on a server whose activity was polled before. A restarted
/// collector knows only what the checkpoint says.
fn incidents(reads: &[QueueSample]) -> Vec<usize> {
    let mut before = read(0, queue(NOBODY, NOBODY), None).checkpoint;
    let polled = UtcInstant::parse("2020-01-01T12:00:30Z").unwrap();
    before.watch = Some(watched(None, &"a".repeat(64), &polled, true));
    let mut open = Vec::new();
    for (number, queue) in (1..).zip(reads) {
        let update = read(5 * number, queue.clone(), Some(&before));
        open.push(update.checkpoint.episodes.len());
        before = serde_json::from_slice(&serde_json::to_vec(&update.checkpoint).unwrap()).unwrap();
    }
    open
}

#[test]
fn one_new_connection_that_waits_a_second_for_a_worker_opens_an_incident() {
    assert_eq!(incidents(&[queue(NOBODY, (1, Some(1_000)))]), [1]);
    assert_eq!(incidents(&[queue(NOBODY, (1, Some(999)))]), [0]);
    assert_eq!(incidents(&[queue((1, Some(1_000)), NOBODY)]), [1], "a task of this database counts as before");
}

#[test]
fn five_short_waits_open_an_incident_only_in_the_second_read_in_a_row() {
    let five = || queue(NOBODY, (5, Some(400)));
    let four = || queue(NOBODY, (4, Some(400)));
    assert_eq!(incidents(&[five(), five()]), [0, 1]);
    assert_eq!(incidents(&[four(), four(), four()]), [0, 0, 0]);
    assert_eq!(incidents(&[five(), four(), five()]), [0, 0, 0]);
    assert_eq!(incidents(&[five(), queue(NOBODY, NOBODY), five(), five()]), [0, 0, 0, 1], "nobody waited in between");
    let of_both = || queue((2, Some(300)), (3, Some(400)));
    assert_eq!(incidents(&[of_both(), of_both()]), [0, 1], "they wait for the same workers");
}

#[test]
fn waits_whose_time_nobody_measured_count_only_by_their_number() {
    assert_eq!(incidents(&[queue(NOBODY, (4, None)), queue(NOBODY, (4, None))]), [0, 0]);
    assert_eq!(incidents(&[queue(NOBODY, (5, None)), queue(NOBODY, (5, None))]), [0, 1]);
}

#[test]
fn before_the_first_poll_only_a_long_wait_opens_an_incident() {
    let first = read(0, queue(NOBODY, (5, Some(400))), None);
    let second = read(5, queue(NOBODY, (5, Some(400))), Some(&first.checkpoint));
    assert!(first.checkpoint.episodes.is_empty() && second.checkpoint.episodes.is_empty());
    assert_eq!(read(0, queue(NOBODY, (1, Some(1_000))), None).checkpoint.episodes.len(), 1);
}
