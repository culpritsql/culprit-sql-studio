//! A replica whose receiver can't connect. The server doesn't stop such a receiver for a long time, so the incident can't
//! wait for that. A short restart of the source opens nothing.
use super::{
    CaptureIdentity, CaptureRevision, DiagnosticCheckpoint, DiagnosticEvidenceRef, DiagnosticObservationUpdate,
    DiagnosticOriginalRow, ExportedRecord, SourceObservation, TelemetryRecord, digest, worker_queue::open_after,
};
use crate::telemetry::{
    DiagnosticOriginalCondition, DiagnosticSignal, EngineIncident, ProviderIncident, ReplicationFact,
    SnapshotCaptureHeader,
    fixture::{cases::ReplicationCase, recorded::replication_evidence},
    observe_diagnostic_original,
};
use culprit_model::{
    MeasurementScope,
    native_counters::{CounterUnit, NativeCounterSample},
};
use culprit_mysql_knowledge::{
    diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlPurgedGtids, replication_trends::CHANNEL_SOURCE,
};
use culprit_portable_roster::engine_ids::MYSQL;

/// The state of a thread, and its last error.
type Thread = (&'static str, u64);
type Channel = (Thread, Thread);
const RUNS: Thread = ("Yes", 0);
const HEALTHY: Channel = (RUNS, RUNS);

fn tries_again(error: u64) -> Channel {
    (("Connecting", error), RUNS)
}

fn gave_up(error: u64) -> Channel {
    (("No", error), RUNS)
}

fn read(
    minute: u32,
    (receiver, applier): Channel,
    before: Option<&DiagnosticCheckpoint>,
) -> DiagnosticObservationUpdate {
    let (mut source, mut records) = replication_evidence(ReplicationCase::MySqlPurgedGtids);
    let read_at = format!("2020-01-01T12:{minute:02}:00Z");
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut source.observation
    else {
        panic!("a read that names its server")
    };
    for time in [
        &mut snapshot.observed_from,
        &mut snapshot.observed_until,
        &mut execution.observed_from,
        &mut execution.observed_until,
    ] {
        time.clone_from(&read_at);
    }
    let [TelemetryRecord::Replication(row)] = &mut records[..] else { panic!("one channel") };
    let ReplicationFact::Native(channel) = &mut row.fact else { panic!("in the form that engines share") };
    let measured = &mut channel.measurements;
    measured.properties.remove(MysqlPurgedGtids::PROPERTY);
    for (name, value) in [("source_user", "repl"), ("io_running", receiver.0), ("sql_running", applier.0)] {
        measured.properties.insert(name.into(), value.into());
    }
    let error = |key, code, field| {
        NativeCounterSample::gauge(key, code, CounterUnit::Count, MeasurementScope::Server, CHANNEL_SOURCE, field)
    };
    measured.counters =
        vec![error("io-error-code", receiver.1, "last_io_errno"), error("sql-error-code", applier.1, "last_sql_errno")];
    let revision =
        CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: (minute + 1).to_string() };
    let capture = CaptureIdentity { observation_id: format!("channels-{minute}"), revision: Some(revision) };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &MYSQL);
    let row = ExportedRecord::new_in(&source, &capture, records.remove(0), engine).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(read_at.as_bytes()), &row, 0).unwrap();
    let handed = [DiagnosticOriginalRow { reference: &reference, record: &row.record }];
    observe_diagnostic_original(&source, &reference.capture_ref(), &handed, before, &[], &read_at).unwrap()
}

fn incidents(reads: &[Channel]) -> Vec<usize> {
    open_after(reads, |minute, channel, before| read(minute, *channel, before))
}

#[test]
fn a_receiver_that_fails_with_the_same_error_in_two_reads_opens_an_incident() {
    for (error, why) in [(1045, "its login is refused"), (2003, "nobody reaches the source")] {
        assert_eq!(incidents(&[tries_again(error); 3]), [0, 1, 1], "{why}");
        assert_eq!(incidents(&[gave_up(error)]), [1], "a receiver that gave up needs no second read: {why}");
    }
}

#[test]
fn a_short_restart_of_the_source_and_an_error_that_changes_open_nothing() {
    assert_eq!(incidents(&[HEALTHY; 3]), [0, 0, 0]);
    assert_eq!(incidents(&[HEALTHY, tries_again(2003), HEALTHY, HEALTHY]), [0; 4]);
    assert_eq!(incidents(&[tries_again(2003), HEALTHY, tries_again(2003)]), [0; 3], "it was connected in between");
    assert_eq!(incidents(&[tries_again(2003), tries_again(2013), tries_again(2003)]), [0; 3]);
    assert_eq!(incidents(&[tries_again(0); 3]), [0; 3], "its first try has no result yet");
}

#[test]
fn the_incident_names_the_refused_login_and_goes_on_when_the_receiver_gives_up() {
    let first = read(0, tries_again(1045), None).checkpoint;
    let opened = read(5, tries_again(1045), Some(&first)).checkpoint;
    let gave_up = read(10, gave_up(1045), Some(&opened)).checkpoint;
    let [[before], [after]] = [&opened.episodes[..], &gave_up.episodes[..]] else { panic!("one incident") };
    assert_eq!(before.id, after.id);
    let DiagnosticSignal::OriginalObservation {
        condition:
            DiagnosticOriginalCondition::Provider {
                incident:
                    ProviderIncident::Engine(EngineIncident::Mysql(MysqlDiagnosticIncident::ChannelStopped(failure))),
            },
        ..
    } = &before.signal
    else {
        panic!("a channel")
    };
    assert_eq!((failure.receiver, failure.refused_login.as_deref()), (Some(1045), Some("repl")));
    assert!(read(15, HEALTHY, Some(&gave_up)).checkpoint.episodes.iter().all(|one| one.lifecycle.has_ended()));
}

/// The replica gets no more changes either way, and the error of the applier says why.
#[test]
fn a_receiver_that_tries_again_makes_no_second_incident_of_a_stopped_applier() {
    let stopped = ("No", 1062);
    let reads = [(RUNS, stopped), (("Connecting", 2003), stopped), (("Connecting", 2003), stopped), (RUNS, stopped)];
    assert_eq!(incidents(&reads), [1; 4]);
}
