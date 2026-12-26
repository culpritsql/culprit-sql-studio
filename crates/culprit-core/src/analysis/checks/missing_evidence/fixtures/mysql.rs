use culprit_model::{catalog::TableStorage, coverage::sources};
use culprit_mysql_knowledge::galera::ClusterHealth;

use super::{draft, fixture, sequence};
use crate::SnapshotDraft;

/// One node of a Galera cluster, with a table whose last partition ends in two days.
pub(super) fn galera_node(in_cluster: bool, flow_control_paused: f64) -> SnapshotDraft {
    let fixture = fixture(&culprit_mysql_portable::PROFILE).table("events", |table| {
        table.storage = Some(TableStorage {
            options: vec!["partition_bound=VALUES LESS THAN ('2026-10-13'):p202610".into()],
            ..Default::default()
        });
    });
    let read =
        [culprit_mysql_knowledge::reads::sources::CLUSTER_HEALTH.name, sources::PARTITIONS, sources::SEQUENCE_CAPACITY];
    let mut scan = draft(fixture, &read);
    // MySQL has no such source.
    scan.sources.retain(|outcome| outcome.source != sources::TABLE_STORAGE);
    let health = ClusterHealth {
        ready: Some(in_cluster),
        connected: Some(true),
        primary_component: Some(true),
        local_state: Some("Synced".into()),
        flow_control_paused: Some(flow_control_paused),
        ..Default::default()
    };
    crate::facts::mysql::set_cluster_health(&mut scan, Some(health)).unwrap();
    scan.set_sequences(vec![sequence("events", 1_000)]);
    scan
}
