use super::*;
use crate::capture_fixtures::galera::GaleraCase;
use crate::capture_fixtures::galera::galera_evidence;
use crate::capture_fixtures::group_replication::GroupReplicationCase;
use crate::capture_fixtures::group_replication::group_replication_evidence;
use culprit_model::Counter;
use culprit_model::resources::REPLICA_BEHIND_BYTES;
use culprit_model::{
    MeasurementScope, NativeActivityIdentity,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    replication::NativeReplicationSample,
};
use culprit_mysql_knowledge::group_replication::MysqlGroupReplicationPoint;
use culprit_mysql_knowledge::replication_trends::MysqlReplicationGauge;
use culprit_postgres_knowledge::replication::PostgresReplicationGauge;
use culprit_protocol::DiagnosticLifecycle;

fn timestamps(index: u32) -> (String, String) {
    (format!("2020-01-01T12:00:{:02}Z", index * 2), format!("2020-01-01T12:00:{:02}Z", index * 2 + 1))
}

pub(super) fn galera(index: u32, queue: u64) -> Frame {
    let (mut source, mut records) = galera_evidence(GaleraCase::Queued);
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GaleraScope {
                metadata,
            })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    (snapshot.observed_from, snapshot.observed_until) = timestamps(index);
    metadata.observed_at.clone_from(&snapshot.observed_from);
    let [TelemetryRecord::Operational(row)] = records.as_mut_slice() else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::MariadbGalera(point),
    )) = &mut row.body
    else {
        unreachable!()
    };
    point.observed_from.clone_from(&snapshot.observed_from);
    point.observed_until.clone_from(&snapshot.observed_until);
    point.send_queue = Some(Counter::new(queue));
    point.receive_queue = Some(Counter::new(queue));
    Frame { source, records }
}

pub(super) fn group(index: u32, queue: u64) -> Frame {
    let (source, records) = group_replication_evidence(GroupReplicationCase::Queued);
    group_at(index, source, records, Some(queue))
}

/// This read of a group at another time, with this queue on its server if there is one.
pub(super) fn group_at(
    index: u32,
    mut source: CollectionDescription,
    mut records: Vec<TelemetryRecord>,
    queue: Option<u64>,
) -> Frame {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GroupReplicationScope {
                metadata,
            })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    (snapshot.observed_from, snapshot.observed_until) = timestamps(index);
    metadata.observed_at.clone_from(&snapshot.observed_from);
    for record in &mut records {
        let TelemetryRecord::Operational(row) = record else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::MysqlGroupReplication(point),
        )) = &mut row.body
        else {
            unreachable!()
        };
        match point.as_mut() {
            MysqlGroupReplicationPoint::Member(member) => member.observed_at.clone_from(&metadata.observed_at),
            MysqlGroupReplicationPoint::Statistics(stats) => {
                stats.observed_at.clone_from(&metadata.observed_at);
                if let Some(queue) = queue.map(Counter::new) {
                    (stats.applier_queue, stats.certification_queue) = (Some(queue), Some(queue));
                }
            }
        }
    }
    Frame { source, records }
}

fn postgres(index: u32, retained: u64, slot: bool) -> Frame {
    let (relation, native_id, counter) =
        if slot { ("pg_replication_slots", "consumer", "kept") } else { ("pg_stat_replication", "74", "behind") };
    let source = source(culprit_portable_roster::engine_ids::POSTGRES, "postgres-replication", relation, index * 2, 1);
    let (at, _) = timestamps(index);
    let generation = "2020-01-01T11:00:00Z";
    let values = [
        ("observed_at", at),
        ("active", "true".into()),
        ("active_pid", "74".into()),
        ("backend_start", generation.into()),
        ("state", "streaming".into()),
        ("slot_type", "logical".into()),
        ("slot_name", "consumer".into()),
        ("kind", "slot".into()),
        ("restart_lsn", format!("0/{:04X}", index * 17)),
    ];
    let data = NativeCounterSet {
        identity: NativeIdentity::new(relation)
            .qualified("native_id", native_id)
            .qualified("backend_start", generation),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            counter,
            retained,
            CounterUnit::Bytes,
            MeasurementScope::Server,
            relation,
            counter,
        )],
        properties: values.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let mut sample = NativeReplicationSample::new(data).unwrap();
    sample.session = Some(NativeActivityIdentity { id: "74".into(), generation: generation.into() });
    if slot {
        sample.slot_name = Some("consumer".into());
    }
    let record = TelemetryRecord::Replication(ReplicationObservation {
        source: relation.into(),
        fact: ReplicationFact::Native(Box::new(sample)),
    });
    Frame { source, records: vec![record] }
}

async fn verify_lifecycle(frame: impl Fn(u32, u64) -> Frame, threshold: u64, expected: &[ReplicationGauge]) {
    let mut harness = Harness::new().await;
    let mut ids = std::collections::BTreeSet::new();
    for (index, value) in [1, threshold + 1, threshold + 2, threshold + 3, 0].into_iter().enumerate() {
        harness.capture(frame(index as u32, value)).await;
        assert_eq!(harness.work(1).await, 1);
        let checkpoint = harness.checkpoint().await;
        if (2..4).contains(&index) {
            let actual: std::collections::BTreeSet<_> = checkpoint
                .episodes
                .iter()
                .map(|episode| {
                    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
                    episode.signal.replication_pressure().unwrap().gauge
                })
                .collect();
            assert_eq!(actual, expected.iter().copied().collect());
            let current = checkpoint.episodes.iter().map(|episode| episode.id.clone()).collect();
            if index == 2 {
                ids = current
            } else {
                assert_eq!(ids, current);
            }
        } else {
            assert!(checkpoint.episodes.is_empty(), "unexpected live pressure at {index}");
        }
    }
    assert_eq!(harness.calls.counts(), [5; 4]);
}

#[tokio::test]
async fn postgres_consumer_generation_qualifies_advancing_slot_and_sender_positions() {
    verify_lifecycle(
        |i, n| postgres(i, n, true),
        REPLICA_BEHIND_BYTES,
        &[ReplicationGauge::Postgres(PostgresReplicationGauge::RetainedWal)],
    )
    .await;
    verify_lifecycle(
        |i, n| postgres(i, n, false),
        REPLICA_BEHIND_BYTES,
        &[ReplicationGauge::Postgres(PostgresReplicationGauge::SenderReplayBytes)],
    )
    .await;
}

/// Every bulk load lets a replica fall behind for a moment.
#[tokio::test]
async fn a_replica_that_is_only_a_little_behind_opens_nothing_although_it_falls_behind_further() {
    for slot in [true, false] {
        let mut harness = Harness::new().await;
        for (index, value) in [1, 100 << 20, 200 << 20, 300 << 20, REPLICA_BEHIND_BYTES - 1].into_iter().enumerate() {
            harness.capture(postgres(index as u32, value, slot)).await;
            assert_eq!(harness.work(1).await, 1);
            assert!(harness.checkpoint().await.episodes.is_empty(), "opened at {value} bytes");
        }
        harness.capture(postgres(5, REPLICA_BEHIND_BYTES + (100 << 20), slot)).await;
        assert_eq!(harness.work(1).await, 1);
        assert_eq!(harness.checkpoint().await.episodes.len(), 1, "it is far behind now and still falls behind");
    }
}

#[tokio::test]
async fn shared_queue_pairs_have_independent_incidents_on_the_original_member() {
    verify_lifecycle(
        group,
        100,
        &[
            ReplicationGauge::Mysql(MysqlReplicationGauge::ApplierQueue),
            ReplicationGauge::Mysql(MysqlReplicationGauge::CertificationQueue),
        ],
    )
    .await;
    verify_lifecycle(
        galera,
        100,
        &[
            ReplicationGauge::Mysql(MysqlReplicationGauge::GaleraReceiveQueue),
            ReplicationGauge::Mysql(MysqlReplicationGauge::GaleraSendQueue),
        ],
    )
    .await;
}
