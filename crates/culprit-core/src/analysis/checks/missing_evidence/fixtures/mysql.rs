use culprit_model::{
    CounterStart,
    catalog::TableStorage,
    coverage::sources,
    resources::{Replica, ReplicaRole, SignalUnit, signal_id},
};
use culprit_mysql_knowledge::galera::ClusterHealth;

use super::{connections, draft, fixture, forgotten_transaction, of_the_server, sequence};
use crate::SnapshotDraft;

/// One node of a Galera cluster, with a table whose last partition ends in two days.
pub(super) fn galera_node(in_cluster: bool, flow_control_paused: f64) -> SnapshotDraft {
    let fixture =
        fixture(&culprit_mysql_portable::PROFILE).dating_counters(CounterStart::ServerStart).table("events", |table| {
            (table.seq_scans, table.index_scans, table.modifications_since_analyze) = (None, None, None);
            (table.dead_rows, table.lob_bytes, table.is_heap) = (None, None, None);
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
    culprit_mysql_knowledge::facts::scan::set_cluster_health(&mut scan, Some(health)).unwrap();
    scan.set_sequences(vec![sequence("events", 1_000)]);
    scan
}

/// Sessions of the whole server wait for rows, for the definitions of tables and for a free connection, and one of them
/// forgot to end its transaction. Or nobody waits and nothing is open.
pub(super) fn waiting(is_busy: bool) -> SnapshotDraft {
    let amount = |busy| if is_busy { busy } else { 0.0 };
    let minutes_an_hour = |minutes: f64| amount(minutes * 60_000.0);
    let signals = vec![
        of_the_server(signal_id::ROW_LOCK_WAITS, amount(240.0), SignalUnit::PerHour),
        of_the_server(signal_id::ROW_LOCK_TIME, minutes_an_hour(2.0) * 240.0, SignalUnit::Milliseconds),
        of_the_server(signal_id::ROW_LOCK_AVG, amount(500.0), SignalUnit::Milliseconds),
        of_the_server(signal_id::METADATA_LOCK_TIME, minutes_an_hour(2.0), SignalUnit::Milliseconds),
        connections(amount(92.0)),
        of_the_server(signal_id::MAX_USED_CONNECTIONS, amount(95.0), SignalUnit::Percent),
    ];
    let fixture =
        fixture(&culprit_mysql_portable::PROFILE).dating_counters(CounterStart::ServerStart).pressure(|pressure| {
            pressure.signals = signals;
            pressure.oldest_transaction = is_busy.then(forgotten_transaction);
        });
    draft(fixture, &[culprit_mysql_knowledge::reads::sources::GLOBAL_STATUS.name, sources::OPEN_TRANSACTIONS])
}

/// It is ten minutes behind its source, and its optimizer guesses how many orders are open.
pub(super) fn replica_that_guesses() -> SnapshotDraft {
    const PLAN: &str = r#"{"query_block": {"select_id": 1, "cost_info": {"query_cost": "50000.20"}, "table": {
        "table_name": "orders", "access_type": "ALL", "possible_keys": ["ix_customer"],
        "rows_examined_per_scan": 500000, "rows_produced_per_join": 50000, "filtered": "10.00",
        "attached_condition": "(`app`.`orders`.`status` = 'open')"}}}"#;
    let fixture = fixture(&culprit_mysql_portable::PROFILE)
        .dating_counters(CounterStart::ServerStart)
        .table("orders", |table| {
            table.rows = Some(500_000.0);
            (table.dead_rows, table.lob_bytes, table.is_heap) = (None, None, None);
        })
        .query("open-orders", "SELECT total FROM orders WHERE status = ?", |_| {})
        .with(|fields| fields.histograms = Some(Vec::new()))
        .pressure(|pressure| {
            let mut replica = Replica::new("source", ReplicaRole::Replica);
            replica.lag_seconds = Some(600.0);
            pressure.replicas.push(replica);
        });
    let mut scan = draft(fixture, &[sources::HISTOGRAMS]);
    // MySQL has no such source.
    scan.sources.retain(|outcome| outcome.source != sources::TABLE_STORAGE);
    let roster = culprit_portable_roster::builtin_roster();
    let plan = crate::analysis::plan_presentation::scope(&roster)
        .read_retained(PLAN, &culprit_portable_roster::engine_ids::MYSQL, |_, _| {})
        .unwrap();
    scan.workload.as_mut().unwrap().queries[0].plan = plan;
    scan
}
