//! A replica stopped because its rows aren't those of its source, and the incident asks it which logins wrote to it.
use super::*;
use crate::capture_fixtures::{mysql_metadata_context::metadata_lock_original, replication::replication_evidence};
use culprit_core::telemetry::fixture::cases::ReplicationCase;
use culprit_model::replication::NativeReplicationSample;
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    replica_writers::{DUPLICATE_KEY, REPLICA_WRITERS_SOURCE, ReplicaClientWrites, ReplicaWriters},
    source_question::{MysqlAnswer, MysqlQuestion},
};
use culprit_protocol::declared_reads::ReadRow;

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mysql(MysqlQuestion::ReplicaWriters);
const ASKED: [&str; 2] = ["2020-01-01T12:00:02Z", "2020-01-01T12:00:03Z"];

/// A poll of the replica in which nobody works. It finds the way for the questions about this server.
fn poll() -> CollectionDescription {
    let mut source = metadata_lock_original().source;
    let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { panic!("a poll") };
    (frame.native_rows, frame.observations) = (0, 0);
    frame.coverage = StateSourceCoverage::collected(frame.coverage.source.clone(), 0);
    source
}

/// The applier of the same server stopped with this error, and its receiver goes on.
fn stopped_with(error: u32) -> Frame {
    let (mut source, mut records) = replication_evidence(ReplicationCase::MySqlPurgedGtids);
    let replica = poll();
    (source.target, source.partition) = (replica.target, replica.partition);
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }), .. } =
        &mut source.observation
    else {
        panic!("a read of the channels")
    };
    (execution.target, execution.partition) = (source.target.clone(), source.partition.clone());
    let [TelemetryRecord::Replication(row)] = records.as_mut_slice() else { panic!("one channel") };
    let ReplicationFact::Native(sample) = &row.fact else { panic!("a channel of MySQL") };
    let mut measurements = sample.measurements.clone();
    for (thread, state) in [("io_running", "Yes"), ("sql_running", "No")] {
        measurements.properties.insert(thread.into(), state.into());
    }
    for (counter, now) in [("io-error-code", 0), ("sql-error-code", u64::from(error))] {
        let of_thread = measurements.counters.iter_mut().find(|sample| sample.key == counter).unwrap();
        of_thread.value = culprit_model::native_counters::MeasurementValue::count(now);
    }
    row.fact = ReplicationFact::Native(Box::new(NativeReplicationSample::new(measurements).unwrap()));
    Frame { source, records }
}

async fn after(error: u32) -> Harness {
    let mut fixture = Harness::with_activity(Frame { source: poll(), records: vec![] }).await;
    fixture.read_before(stopped_with(error)).await;
    that_answers(fixture, QUESTION, "fixture.replica-writers")
}

pub(in crate::collector::fleet::investigations::tests) async fn fixture() -> Harness {
    after(DUPLICATE_KEY).await
}

/// Somebody imported rows on the replica, and it lets clients write.
pub(in crate::collector::fleet::investigations) fn frame(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
) -> Frame {
    let [observed_from, observed_until] = ASKED.map(String::from);
    let found = ReplicaWriters {
        observed_at: observed_from.clone(),
        started_at: "2020-01-01T06:00:00Z".into(),
        logins: vec!["import".into()],
        may_write: ReplicaClientWrites::Everybody,
    };
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        observed_from: observed_from.clone(),
        observed_until: observed_until.clone(),
        database_writable: Some(true),
    };
    let row = culprit_core::Observation::engine_sample(
        REPLICA_WRITERS_SOURCE,
        found.key().unwrap(),
        culprit_core::facts::EngineFact::Mysql(MysqlFact::ReplicaWriters(Box::new(found))),
    );
    Frame {
        source: CollectionDescription {
            target: focus.target.clone(),
            partition: SourcePartition::Target,
            source: REPLICA_WRITERS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::source_read(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlCaptureDataset::ReplicaWriters)),
                    records: 1,
                    observed_from,
                    observed_until,
                    sources: vec![StateSourceCoverage::collected(REPLICA_WRITERS_SOURCE.into(), 1)],
                },
                focus.question,
                focus.key().unwrap(),
                context,
            ),
        },
        records: vec![TelemetryRecord::Operational(row)],
    }
}

#[tokio::test]
async fn the_incident_about_a_replica_that_differs_names_who_wrote_to_it() {
    // The rows of the channel leave out whether this server lets clients write, so the question takes that from the poll.
    let has_role = |source: CollectionDescription| source.source_read_context().unwrap().database_writable.is_some();
    assert!(!has_role(stopped_with(DUPLICATE_KEY).source) && has_role(poll()));
    let mut runtime = Runtime::from_fixture(fixture().await).await;
    assert!(runtime.enroll().await, "the incident has everything that the question needs");
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Complete);
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    let analyzed =
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    assert_eq!(analyzed, 1);
    let checkpoints = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await;
    let episodes = checkpoints.unwrap().checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
    let [incident] = episodes.collect::<Vec<_>>().try_into().unwrap();
    let state = &incident.source_reads.get(QUESTION).expect("it asked").state;
    let SourceReadStageState::Answered { answer } = state else { panic!("no answer: {state:?}") };
    let SourceReadAnswer::Mysql(MysqlAnswer::ReplicaWriters(answer)) = answer.as_ref() else { panic!() };
    assert_eq!(answer.found.logins, ["import"]);
    runtime.reconcile().await;
    assert!(!runtime.enroll().await, "it's asked once");
}

/// Whoever changed rows has nothing to do with a table that the replica lacks.
#[tokio::test]
async fn a_channel_that_stopped_for_another_reason_asks_nobody() {
    let mut runtime = Runtime::from_fixture(after(1146).await).await;
    assert!(!runtime.enroll().await);
}
