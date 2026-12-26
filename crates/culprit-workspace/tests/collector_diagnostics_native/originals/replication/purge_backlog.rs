use super::*;
use culprit_model::{
    MeasurementScope,
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
};
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::operations::{INNODB_HISTORY_LENGTH, INNODB_METRICS, INNODB_PURGE_LIMIT};
use culprit_mysql_knowledge::own_histories::MysqlChange;
use culprit_protocol::SourcePartition;

fn history_length(second: u32, length: u64, limit: Option<u64>, instance: &str, complete: bool) -> Frame {
    let source_name = INNODB_METRICS;
    let mut header = source(culprit_portable_roster::engine_ids::MYSQL, "mysql-global-status", source_name, second, 1);
    let snapshot = header.observation.snapshot().unwrap().clone();
    let at = snapshot.observed_from.clone();
    header.partition = SourcePartition::Target;
    header.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        sources: vec![StateSourceCoverage::observed(source_name.into(), 1, complete)],
        ..snapshot
    });
    let scope = MeasurementScope::Server;
    let mut counters = vec![NativeCounterSample::gauge(
        INNODB_HISTORY_LENGTH,
        length,
        CounterUnit::Count,
        scope,
        source_name,
        INNODB_HISTORY_LENGTH,
    )];
    if let Some(target) = limit {
        counters.push(NativeCounterSample::gauge(
            INNODB_PURGE_LIMIT,
            target,
            CounterUnit::Count,
            scope,
            "global_variables",
            INNODB_PURGE_LIMIT,
        ));
    }
    let set = NativeCounterSet {
        identity: NativeIdentity::new(INNODB_HISTORY_LENGTH),
        scope,
        counters,
        ratios: vec![],
        ratio_gaps: vec![],
        properties: [
            ("enabled".into(), "1".into()),
            ("native_type".into(), "value".into()),
            ("counter_member".into(), digest(instance.as_bytes())),
            ("time_enabled".into(), "2020-01-01T09:00:00Z".into()),
            ("counter_observed_at".into(), at),
        ]
        .into(),
    };
    Frame {
        source: header,
        records: vec![TelemetryRecord::Operational(
            culprit_core::Observation::from_counters(source_name, set).unwrap(),
        )],
    }
}

#[tokio::test]
async fn undo_history_must_cross_the_same_native_target_on_the_same_instance_and_replay_both_receipts() {
    let mut history = sealed_history::SealedHistory::new().await;
    let cap = 9_007_199_254_740_993;
    let frames = [
        history_length(0, cap, Some(cap), "first", true),
        history_length(2, cap + 1, Some(cap), "first", true),
        history_length(4, cap + 2, Some(cap), "first", true),
        history_length(6, 2, Some(0), "first", true),
        history_length(8, 4, Some(3), "first", true),
        history_length(10, 2, Some(3), "first", true),
        history_length(12, 9, Some(3), "second", true),
        history_length(14, 0, Some(3), "second", true),
        history_length(16, 10, Some(3), "second", false),
        history_length(18, 11, Some(3), "second", true),
        history_length(20, 0, None, "second", true),
        history_length(22, 12, Some(3), "second", true),
    ];
    let mut previous = None;
    let mut opened = None;
    // The incident goes on with the second read above the limit. Without a limit nobody can tell, and two reads below it end
    // the incident.
    let later =
        [(2, DiagnosticLifecycle::Active), (3, DiagnosticLifecycle::Uncertain), (5, DiagnosticLifecycle::Resolved)];
    for (index, frame) in frames.into_iter().enumerate() {
        let capture = history.capture(frame).await;
        let revisions = history.analyze_and_replay(&capture).await;
        if index == 1 {
            let [revision] = revisions.as_slice() else { panic!("expected one purge target crossing") };
            let Some(CounterIncidentInterval::Mysql(MysqlChange::Operational(OperationalChange::PurgeBacklog(change)))) =
                revision.episode.signal.counter_interval()
            else {
                panic!("expected purge history")
            };
            assert_eq!(Some(&change.before.reference.capture), previous.as_ref());
            assert_eq!(change.after.reference.capture, capture);
            assert_eq!(change.after.history_length.get(), cap + 1);
            assert_eq!(revision.episode.scope.measurement_scope, MeasurementScope::Server);
            assert!(revision.inputs.contains(&change.before.reference));
            opened = Some(revision.episode.id.clone());
        } else if let Some((_, lifecycle)) = later.iter().find(|(at, _)| *at == index) {
            let [revision] = revisions.as_slice() else { panic!("the same incident at {index}") };
            assert_eq!((&revision.episode.lifecycle, Some(&revision.episode.id)), (lifecycle, opened.as_ref()));
        } else {
            assert!(revisions.is_empty(), "unexpected incident at {index}");
        }
        previous = Some(capture);
    }
}
