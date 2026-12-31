//! The question about logins that have changed rows on a replica that stopped, and what its counters answer.
use super::*;
use culprit_core::telemetry::{CollectionSelection, SourceReadExecutionScope};
use culprit_model::{
    DatabaseIdentity, NativeIdentity, StateSourceCoverage, error_detail::CollectionStop, plan::digest,
};
use culprit_mysql_knowledge::{
    incidents::MysqlChannelFailure,
    member_loss::test_support::lost_member,
    reads::Flavor,
    replica_writers::{DUPLICATE_KEY, REPLICA_WRITERS_SOURCE, ReplicaClientWrites, ReplicaWriters},
    replication_trends::CHANNEL_SOURCE,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    SourcePartition, TelemetryStream, batch_id,
};

const CHANNEL: &str = "east";
const ASKED: [&str; 2] = ["2026-12-31T07:10:02Z", "2026-12-31T07:10:03Z"];

fn stopped_with(applier: u32) -> MysqlChannelFailure {
    MysqlChannelFailure {
        channel: CHANNEL.into(),
        receiver: None,
        applier: Some(applier),
        refused_login: None,
        source_purged: false,
    }
}

/// The process whose channel has stopped, while it's asked.
fn execution(epoch: &str) -> NativeReadContext {
    let server =
        culprit_mysql_knowledge::instance::resource(Flavor::Mysql, "bbbbbbbb-0000-4000-8000-000000000002").unwrap();
    let [observed_from, observed_until] = ASKED.map(String::from);
    NativeReadContext {
        target: DatabaseIdentity::server(culprit_mysql_knowledge::ID, "orders", "db.example", 3306, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(epoch.into()) },
        observed_from,
        observed_until,
        database_writable: Some(true),
    }
}

pub(crate) fn replica_writers_question() -> CollectionRequest {
    asked_about(stopped_with(DUPLICATE_KEY))
}

fn asked_about(failure: MysqlChannelFailure) -> CollectionRequest {
    let context = execution("start");
    let stream = TelemetryStream::ReplicationSamples;
    let channel = NativeIdentity::new(serde_json::to_string(CHANNEL).unwrap());
    let capture = lost_member().still_missing.reference;
    let basis = DiagnosticEvidenceRef {
        batch_id: batch_id(&capture.capture.observation_id, stream).unwrap(),
        stream,
        source_scope_id: digest(b"channel scope"),
        native_key: NativeRecordIdentity::Replication { source: CHANNEL_SOURCE.into(), key: channel.key().unwrap() },
        ..capture
    };
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: context.target.clone(),
        question: REPLICA_WRITERS,
        prerequisite: SourceReadPrerequisite::Mysql(MysqlPrerequisite::ReplicaDiffers { failure: Box::new(failure) }),
    };
    let execution = SourceReadExecutionScope::from_context(REPLICA_WRITERS, &context).unwrap();
    let declared = DECLARED.iter().find(|read| matches!(read.kind, ReadKind::ReplicaWriters)).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: declared.bounded(&CollectionBudget::default()),
    }
}

pub(crate) fn replica_writers_capture(epoch: &str) -> FrozenCapture {
    let found = ReplicaWriters {
        observed_at: ASKED[0].into(),
        started_at: "2026-12-30T07:00:00Z".into(),
        logins: vec!["app".into()],
        may_write: ReplicaClientWrites::Everybody,
    };
    let coverage = StateSourceCoverage::collected(REPLICA_WRITERS_SOURCE.into(), 1);
    FrozenCapture::ReplicaWriters { execution: execution(epoch), found: Box::new(found), coverage }
}

/// The logins can't explain why another kind of change failed.
#[test]
fn only_a_channel_whose_rows_differ_from_the_source_is_asked_about() {
    assert!(matches!(prepare_mysql_capture(&replica_writers_question()).unwrap().0, CaptureSelection::ReplicaWriters));
    let missing_table = asked_about(stopped_with(1146));
    let refused = prepare_mysql_capture(&missing_table).err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
}

#[test]
fn the_answer_is_one_row_from_the_process_whose_channel_stopped() {
    let request = replica_writers_question();
    let FrozenObservation { description, records } =
        bind_mysql_frozen(replica_writers_capture("start"), &request).unwrap();
    description.matches_request(&request).unwrap();
    assert!(description.observation.covers_request());
    assert_eq!(description.source, REPLICA_WRITERS_SOURCE);
    let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!("one row, not {records:?}") };
    assert_eq!(row.source, REPLICA_WRITERS_SOURCE);
    let restarted = bind_mysql_frozen(replica_writers_capture("restarted"), &request);
    assert!(restarted.is_err(), "a restarted server counts from its new start");
}
