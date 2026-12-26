//! Scheduled InnoDB counters belong to an instance and to one native metric window.

use super::*;
use culprit_model::ResetMarker;
use culprit_model::{
    MeasurementScope,
    identity::NativeIdentity,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
};
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use culprit_mysql_knowledge::{innodb_waits::InnodbWait, operations::INNODB_METRICS};
use culprit_protocol::SourcePartition;

const ENABLED: &str = "2020-01-01T08:00:00Z";
const RESET: &str = "2020-01-01T09:00:00Z";

fn metrics(second: u32, count: u64, member: &str, enabled: &str, reset: Option<&str>) -> Frame {
    let mut header =
        source(culprit_portable_roster::engine_ids::MYSQL, "mysql-global-status", INNODB_METRICS, second, 3);
    header.partition = SourcePartition::Target;
    let previous = header.observation.snapshot().unwrap().clone();
    let at = previous.observed_from.clone();
    header.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        ..previous
    });
    let records = ["log_waits", "buffer_pool_wait_free", "lock_timeouts"]
        .into_iter()
        .map(|name| {
            let scope = MeasurementScope::Server;
            let mut sample = NativeCounterSample::gauge(
                "count_reset",
                count,
                CounterUnit::Count,
                scope,
                INNODB_METRICS,
                "count_reset",
            );
            sample.reset = ResetMarker::At(reset.unwrap_or(enabled).into());
            sample.nature = CounterNature::Cumulative;
            let mut properties = std::collections::BTreeMap::from([
                ("enabled".into(), "1".into()),
                ("native_type".into(), if name == "lock_timeouts" { "counter" } else { "status_counter" }.into()),
                ("product".into(), "MySQL".into()),
                ("counter_member".into(), digest(member.as_bytes())),
                ("counter_observed_at".into(), at.clone()),
                ("time_enabled".into(), enabled.into()),
            ]);
            if let Some(reset) = reset {
                properties.insert("time_reset".into(), reset.into());
            }
            let set = NativeCounterSet {
                identity: NativeIdentity::new(name),
                scope,
                properties,
                counters: vec![sample],
                ratios: vec![],
                ratio_gaps: vec![],
            };
            TelemetryRecord::Operational(culprit_core::Observation::from_counters(INNODB_METRICS, set).unwrap())
        })
        .collect();
    Frame { source: header, records }
}

#[tokio::test]
async fn only_new_instance_waits_in_a_continuous_window_survive_sealed_archive_replay() {
    let mut history = sealed_history::SealedHistory::new().await;
    let mut prior = None;
    let base = 9_007_199_254_740_993;
    let mut known = std::collections::BTreeSet::new();
    let frames = [
        metrics(0, base, "a", ENABLED, None),
        metrics(2, base + 10, "a", ENABLED, None),
        metrics(4, base + 19, "a", ENABLED, None),
        metrics(6, base + 29, "a", ENABLED, None),
        metrics(8, base + 40, "a", ENABLED, Some(RESET)),
        metrics(10, base + 60, "b", ENABLED, Some(RESET)),
        metrics(12, base + 80, "b", "2020-01-01T12:00:12Z", None),
        metrics(14, base + 89, "b", "2020-01-01T12:00:12Z", None),
    ];
    for (index, frame) in frames.into_iter().enumerate() {
        let capture = history.capture(frame).await;
        let revisions = history.analyze_and_replay(&capture).await;
        if index == 1 {
            assert_eq!(revisions.len(), 3);
            let mut waits = std::collections::BTreeSet::new();
            for revision in &revisions {
                let Some(CounterIncidentInterval::Mysql(MysqlChange::Operational(OperationalChange::Wait(interval)))) =
                    revision.episode.signal.counter_interval()
                else {
                    panic!("missing InnoDB interval")
                };
                assert_eq!(interval.increase(), Some(10));
                assert_eq!(Some(&interval.before.reference.capture), prior.as_ref());
                assert!(revision.inputs.contains(&interval.before.reference));
                assert_eq!(revision.episode.scope.measurement_scope, MeasurementScope::Server);
                assert_eq!(sealed_history::times(revision, [prior.as_ref().unwrap(), &capture]), 1);
                known.insert(revision.episode.id.clone());
                waits.insert(interval.wait);
            }
            assert_eq!(
                waits,
                std::collections::BTreeSet::from([
                    InnodbWait::FreeBufferPage,
                    InnodbWait::RedoLogBuffer,
                    InnodbWait::LockTimeout
                ])
            );
        } else if index == 3 {
            // Ten more of each: the same three incidents, and none for the nine in between.
            let again = revisions.iter().map(|revision| {
                assert_eq!(sealed_history::times(revision, [prior.as_ref().unwrap(), &capture]), 2);
                revision.episode.id.clone()
            });
            assert_eq!(again.collect::<std::collections::BTreeSet<_>>(), known);
        } else {
            assert!(revisions.is_empty(), "unexpected interval at {index}");
        }
        prior = Some(capture);
    }
}
