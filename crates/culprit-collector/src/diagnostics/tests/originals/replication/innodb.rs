//! Scheduled InnoDB counters belong to an instance and to one native metric window.
use super::*;
use crate::delivery::{file_store::FileRecoveryStore, recovery::RecoveryStore};
use culprit_core::ResetMarker;

const ENABLED: &str = "2020-01-01T08:00:00Z";
const RESET: &str = "2020-01-01T09:00:00Z";

fn metrics(second: u32, count: u64, member: &str, enabled: &str, reset: Option<&str>) -> Frame {
    let mut header = source(Engine::Mysql, "mysql-global-status", INNODB_METRICS_SOURCE, second, 3);
    header.partition = SourcePartition::Target;
    let previous = header.observation.snapshot().unwrap().clone();
    let at = previous.observed_from.clone();
    header.observation =
        SourceObservation::Snapshot(StateSnapshotDescription { dataset: SnapshotDataset::Operational, ..previous });
    let records = ["log_waits", "buffer_pool_wait_free", "lock_timeouts"]
        .into_iter()
        .map(|name| {
            let scope = MeasurementScope::Server;
            let mut sample = NativeCounterSample::gauge(
                "count_reset",
                count,
                CounterUnit::Count,
                scope,
                INNODB_METRICS_SOURCE,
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
            TelemetryRecord::Operational(OperationalObservation::from_counters(INNODB_METRICS_SOURCE, set).unwrap())
        })
        .collect();
    Frame { source: header, records }
}

#[tokio::test]
async fn only_new_instance_waits_in_a_continuous_window_survive_sealed_archive_replay() {
    let dir = tempfile::tempdir().unwrap();
    let contract = Contract::new("pipeline".into(), "shard".into(), "file:innodb".into(), digest(b"schema")).unwrap();
    let store = FileRecoveryStore::create(&dir.path().join("recovery"), contract.clone()).unwrap();
    let owner = store.acquire().await.unwrap();
    let mut harness = Harness::with_recovery_store(Some(store.id())).await;
    harness.outbox.begin_remote_epoch(owner.fence(), 0).await.unwrap();
    let mut prior = None;
    let base = 9_007_199_254_740_993;
    let frames = [
        metrics(0, base, "a", ENABLED, None),
        metrics(2, base + 2, "a", ENABLED, None),
        metrics(4, base + 2, "a", ENABLED, None),
        metrics(6, base + 9, "a", ENABLED, Some(RESET)),
        metrics(8, base + 11, "b", ENABLED, Some(RESET)),
        metrics(10, base + 12, "b", "2020-01-01T12:00:10Z", None),
        metrics(12, base + 15, "b", "2020-01-01T12:00:10Z", None),
    ];
    for (index, frame) in frames.into_iter().enumerate() {
        let capture = harness.capture(frame).await;
        super::super::super::recovery::archive_capture(&harness.outbox, &store, owner.fence(), &contract, &capture)
            .await;
        let input = harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        let analyzed = analyze(&input, &ActivityPolicy::default(), "2020-01-01T12:01:00Z").unwrap();
        if index == 1 {
            assert_eq!(analyzed.revisions.len(), 3);
            let mut waits = std::collections::BTreeSet::new();
            for revision in &analyzed.revisions {
                let Some(CounterIncidentInterval::Innodb(interval)) = revision.episode.signal.counter_interval() else {
                    panic!("missing InnoDB interval")
                };
                assert_eq!(interval.increase(), Some(2));
                assert_eq!(Some(&interval.before.reference.capture), prior.as_ref());
                assert!(revision.inputs.contains(&interval.before.reference));
                assert_eq!(revision.episode.scope.measurement_scope, MeasurementScope::Server);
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
        } else {
            assert!(analyzed.revisions.is_empty(), "unexpected interval at {index}");
        }
        assert_eq!(harness.work(1).await, 1);
        let derived=harness.outbox.status(40,None).await.unwrap().entries.into_iter().find(|entry| {
            matches!(&entry.request.selection, CollectionSelection::Diagnostics{parent,..} if parent.capture==capture)
        }).unwrap().capture;
        super::super::super::recovery::archive_capture(&harness.outbox, &store, owner.fence(), &contract, &derived)
            .await;
        let heads = store.diagnostic_heads(None, 10).await.unwrap();
        let restored =
            crate::delivery::diagnostic_recovery::load_diagnostic_checkpoint(&store, &heads.heads[0]).await.unwrap();
        assert_eq!(restored.checkpoint(), &harness.checkpoint().await);
        prior = Some(capture);
    }
}
