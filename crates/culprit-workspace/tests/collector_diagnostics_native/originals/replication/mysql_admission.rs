use super::*;
use culprit_model::{
    MeasurementScope,
    identity::NativeIdentity,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
};
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use culprit_protocol::SourcePartition;

fn status(second: u32, count: u64, age: Option<u64>, instance: &str) -> Frame {
    const SOURCE: &str = "global-status";
    let samples = [
        ("Connection_errors_max_connections", Some(count), CounterUnit::Count, CounterNature::Cumulative),
        ("Uptime_since_flush_status", age, CounterUnit::Seconds, CounterNature::Gauge),
    ];
    let records: Vec<_> = samples
        .into_iter()
        .filter_map(|(name, value, unit, nature)| {
            let scope = MeasurementScope::Server;
            let mut sample = NativeCounterSample::gauge(name, value?, unit, scope, SOURCE, name);
            sample.nature = nature;
            let set = NativeCounterSet {
                identity: NativeIdentity::new(name),
                scope,
                counters: vec![sample],
                ratios: vec![],
                ratio_gaps: vec![],
                properties: [("counter_member".into(), digest(instance.as_bytes()))].into(),
            };
            Some(TelemetryRecord::Operational(culprit_core::Observation::from_counters(SOURCE, set).unwrap()))
        })
        .collect();
    let mut header =
        source(culprit_portable_roster::engine_ids::MYSQL, "mysql-global-status", SOURCE, second, records.len() as u32);
    header.partition = SourcePartition::Target;
    header.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        ..header.observation.snapshot().unwrap().clone()
    });
    Frame { source: header, records }
}

/// The same answer from a login that may see which server it is.
fn names_its_server(mut frame: Frame, instance: &str) -> Frame {
    let snapshot = frame.source.observation.snapshot().unwrap().clone();
    let member = SharedResourceIdentity {
        engine: engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("database-instance"),
        native: NativeIdentity::new(instance),
    };
    let execution = NativeReadContext {
        target: frame.source.target.clone(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("native-start".into()) },
        database_writable: Some(true),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
    };
    frame.source.observation = SourceObservation::snapshot_acquisition(snapshot, execution, None);
    frame
}

#[test]
fn mysql_status_reopens_only_the_nearest_predecessor_in_the_existing_scope() {
    let frames = [0, 3, 6].map(|second| status(second, 9, Some(100), "server-a"));
    assert_scoped_counter_history("native-counter-history-v1", frames.clone().map(|frame| frame.source));
    let named = frames.map(|frame| names_its_server(frame, "server-a").source);
    assert_scoped_counter_history("native-counter-history-v1", named);
}

#[tokio::test]
async fn capacity_refusals_require_positive_growth_on_the_same_instance_without_an_intervening_status_reset() {
    let unnamed: fn(Frame, &str) -> Frame = |frame, _| frame;
    for header in [unnamed, names_its_server] {
        capacity_refusals(header).await;
    }
}

async fn capacity_refusals(header: fn(Frame, &str) -> Frame) {
    let status = |second, count, age, instance| header(status(second, count, age, instance), instance);
    let mut history = sealed_history::SealedHistory::new().await;
    let frames = [
        status(0, 9, Some(100), "server-a"),
        status(2, 19, Some(102), "server-a"),
        status(4, 28, Some(104), "server-a"),
        status(6, 40, Some(106), "server-a"),
        status(8, 60, Some(0), "server-a"),
        status(10, 80, None, "server-a"),
        status(12, 99, Some(100), "server-b"),
        status(14, 120, Some(102), "server-c"),
    ];
    let mut previous: Option<CaptureIdentity> = None;
    let mut opened = None;
    for (i, frame) in frames.into_iter().enumerate() {
        let capture = history.capture(frame).await;
        let revisions = history.analyze_and_replay(&capture).await;
        if i == 1 {
            let [revision] = revisions.as_slice() else { panic!("expected one refusal interval") };
            let Some(CounterIncidentInterval::Mysql(MysqlChange::Operational(OperationalChange::ConnectionRefusals(
                interval,
            )))) = revision.episode.signal.counter_interval()
            else {
                panic!("refusal evidence")
            };
            assert_eq!(interval.increase(), Some(10));
            assert_eq!(Some(&interval.before.reference.capture), previous.as_ref());
            assert_eq!(interval.after.reference.capture, capture);
            assert!(revision.inputs.contains(&interval.seconds_since_flush.reference));
            assert!(revision.inputs.contains(&interval.before.reference));
            assert_eq!(sealed_history::times(revision, [previous.as_ref().unwrap(), &capture]), 1);
            opened = Some(revision.episode.id.clone());
        } else if i == 3 {
            // Nine refusals in between are below the limit. Twelve more are the second time of the same incident.
            let [revision] = revisions.as_slice() else { panic!("the same incident again") };
            assert_eq!(sealed_history::times(revision, [previous.as_ref().unwrap(), &capture]), 2);
            assert_eq!(Some(&revision.episode.id), opened.as_ref());
        } else {
            assert!(revisions.is_empty(), "unexpected incident at {i}");
        }
        previous = Some(capture);
    }
}
