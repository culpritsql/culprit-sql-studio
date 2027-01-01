use super::harness::{binding, compose, denied, route_probe, scan_options};
use crate::ScanSource;
use crate::mssql::{EngineFact, MssqlFact, telemetry::ReplicationFact};
use culprit_model::{coverage::SourceState, error::ErrorCode, error_detail::CollectionStop};
use culprit_mssql::{
    replication::reads::fixture::without_names,
    row::{NativeRow, Val},
};
use culprit_mssql_provider::{
    native_test_support::scripted::{self, replace},
    sources,
};
use culprit_protocol::{ObservationReadContext, SourceShutdown};
use std::sync::Arc;

const ID: &str = "11111111-2222-3333-4444-555555555555";

fn replication_rows(edition: i64) -> (NativeRow, NativeRow, NativeRow) {
    let layout = NativeRow::of(&[
        ("hadr_enabled", if edition == 8 { Val::Null } else { Val::Int(1) }),
        ("names_visible", Val::Int(1)),
        ("lag_column", Val::Int(1)),
        ("primary_column", Val::Int(1)),
        ("distributed_column", Val::Int(1)),
        ("basic_column", Val::Int(1)),
        ("dtc_column", Val::Int(1)),
        ("database_failover_column", Val::Int(1)),
        ("cluster_column", Val::Int(1)),
        ("required_secondaries_column", Val::Int(1)),
        ("sequence_column", Val::Int(1)),
        ("seeding_column", Val::Int(1)),
        ("read_write_routing_column", Val::Int(1)),
    ]);
    let secondary = NativeRow::of(&[
        ("group_id", Val::Text(ID.into())),
        ("group_database_id", Val::Text(ID.into())),
        ("replica_id", Val::Text(ID.into())),
        ("database_id", Val::Int(5)),
        ("database_name", Val::Text("shop".into())),
        ("native_name", Val::Text("secondary".into())),
        ("is_local", Val::Int(0)),
        ("is_primary", Val::Int(0)),
        ("state", Val::Int(0)),
        ("native_state", Val::Text("NOT SYNCHRONIZING".into())),
        ("mode", Val::Int(0)),
        ("native_mode", Val::Text("ASYNCHRONOUS_COMMIT".into())),
        ("is_suspended", Val::Int(1)),
        ("suspend_reason", Val::Int(2)),
        ("synchronization_health", Val::Int(0)),
        ("log_send_queue_kb", Val::Int(9_007_199_254_740_993)),
        ("redo_queue_kb", Val::Int(42)),
        ("log_send_rate_kb_per_second", Val::Null),
        ("redo_rate_kb_per_second", Val::Int(0)),
        ("secondary_lag_seconds", Val::Int(31)),
        ("is_commit_participant", Val::Int(0)),
        ("database_state", Val::Int(0)),
        ("native_database_state", Val::Text("ONLINE".into())),
        ("native_synchronization_health", Val::Text("NOT_HEALTHY".into())),
        ("native_suspend_reason", Val::Text("SUSPEND_FROM_REDO".into())),
        ("filestream_send_rate_kb_per_second", Val::Int(0)),
        ("low_water_mark_for_ghosts", Val::Null),
        ("recovery_lsn", Val::Text("9999999999999999999999999".into())),
        ("truncation_lsn", Val::Null),
        ("last_sent_lsn", Val::Text("9007199254740993".into())),
        ("last_received_lsn", Val::Null),
        ("last_hardened_lsn", Val::Text("0".into())),
        ("last_redone_lsn", Val::Text("42".into())),
        ("end_of_log_lsn", Val::Null),
        ("last_commit_lsn", Val::Text("41".into())),
        ("last_sent_without_offset", Val::Text("2020-01-01T01:00:00.003".into())),
        ("last_received_without_offset", Val::Null),
        ("last_hardened_without_offset", Val::Null),
        ("last_redone_without_offset", Val::Text("2020-01-01T01:00:01.007".into())),
        ("last_commit_without_offset", Val::Text("2020-01-01T01:00:00.000".into())),
        ("group_catalog_id", Val::Text(ID.into())),
        ("group_state_id", Val::Text(ID.into())),
        ("group_name", Val::Text("shop-group".into())),
        ("group_primary_replica", Val::Text("primary".into())),
        ("group_primary_recovery_health", Val::Int(1)),
        ("group_native_primary_recovery_health", Val::Text("ONLINE".into())),
        ("group_secondary_recovery_health", Val::Null),
        ("group_native_secondary_recovery_health", Val::Null),
        ("group_synchronization_health", Val::Int(1)),
        ("group_native_synchronization_health", Val::Text("PARTIALLY_HEALTHY".into())),
        ("group_failure_condition_level", Val::Int(3)),
        ("group_health_check_timeout_ms", Val::Int(30_000)),
        ("group_automated_backup_preference", Val::Int(2)),
        ("group_native_automated_backup_preference", Val::Text("SECONDARY".into())),
        ("group_is_distributed", Val::Int(0)),
        ("group_is_basic", Val::Int(0)),
        ("group_dtc_support", Val::Int(0)),
        ("group_database_failover", Val::Int(0)),
        ("group_cluster_type", Val::Int(0)),
        ("group_native_cluster_type", Val::Text("WSFC".into())),
        ("group_required_secondaries", Val::Int(0)),
        ("group_configuration_sequence", Val::Int(9_007_199_254_740_993)),
        ("replica_catalog_id", Val::Text(ID.into())),
        ("replica_state_id", Val::Text(ID.into())),
        ("replica_role", Val::Int(2)),
        ("replica_native_role", Val::Text("SECONDARY".into())),
        ("replica_operational_state", Val::Null),
        ("replica_native_operational_state", Val::Null),
        ("replica_connected_state", Val::Int(0)),
        ("replica_native_connected_state", Val::Text("DISCONNECTED".into())),
        ("replica_recovery_health", Val::Null),
        ("replica_native_recovery_health", Val::Null),
        ("replica_synchronization_health", Val::Int(0)),
        ("replica_native_synchronization_health", Val::Text("NOT_HEALTHY".into())),
        ("replica_last_connect_error_number", Val::Int(35206)),
        ("replica_last_connect_error_without_offset", Val::Text("2020-01-01T00:59:00.003".into())),
        ("replica_failover_mode", Val::Int(1)),
        ("replica_native_failover_mode", Val::Text("MANUAL".into())),
        ("replica_session_timeout_seconds", Val::Int(10)),
        ("replica_primary_role_allow_connections", Val::Int(2)),
        ("replica_native_primary_role_allow_connections", Val::Text("ALL".into())),
        ("replica_secondary_role_allow_connections", Val::Int(1)),
        ("replica_native_secondary_role_allow_connections", Val::Text("READ_ONLY".into())),
        ("replica_seeding_mode", Val::Int(1)),
        ("replica_native_seeding_mode", Val::Text("MANUAL".into())),
        ("replica_endpoint_url", Val::Text("TCP://native-replica.invalid:5022".into())),
        ("replica_read_only_routing_url", Val::Text("TCP://read-replica.invalid:1433".into())),
        ("replica_read_write_routing_url", Val::Null),
        ("replica_backup_priority", Val::Int(50)),
        ("replica_created_without_offset", Val::Text("2020-01-01T00:00:00.003".into())),
        ("replica_modified_without_offset", Val::Text("2020-01-01T00:30:00.003".into())),
    ]);
    let primary = replace(
        &secondary,
        &[
            ("replica_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_catalog_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_state_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_role", Val::Int(1)),
            ("replica_native_role", Val::Text("PRIMARY".into())),
            ("native_name", Val::Text("primary".into())),
            ("is_local", Val::Int(1)),
            ("is_primary", Val::Int(1)),
        ],
    );
    (layout, primary, secondary)
}

#[derive(Clone, Copy)]
enum ReplicationMode {
    Normal,
    /// The login may not see the group and the replica in the catalog.
    WithoutNames,
    AllUnavailable,
    Unconfirmed,
}

async fn acquire_replication(
    edition: i64,
    mode: ReplicationMode,
) -> (culprit_model::error::Result<culprit_core::SnapshotDraft>, SourceShutdown) {
    let (mut layout, mut primary, mut secondary) = replication_rows(edition);
    if matches!(mode, ReplicationMode::WithoutNames) {
        layout = replace(&layout, &[("names_visible", Val::Int(0))]);
        (primary, secondary) = (without_names(&primary), without_names(&secondary));
    }
    let unavailable = NativeRow::of(&[("replication_source_error", Val::Int(229))]);
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, edition, "shop") {
            return reply;
        }
        if sql.contains("IsHadrEnabled") {
            return match mode {
                ReplicationMode::Normal | ReplicationMode::WithoutNames => (Ok(vec![layout.clone()]), None),
                ReplicationMode::AllUnavailable | ReplicationMode::Unconfirmed => (Ok(vec![unavailable.clone()]), None),
            };
        }
        if sql.contains("sys.availability_replicas") {
            return (Ok(vec![primary.clone(), secondary.clone()]), None);
        }
        if sql.contains("sys.dm_geo_replication_link_status") {
            let shutdown = matches!(mode, ReplicationMode::Unconfirmed).then_some(SourceShutdown::Unconfirmed);
            return (Ok(vec![unavailable.clone()]), shutdown);
        }
        (denied(), None)
    });
    let driver = binding("fixture.invalid", handler);
    let result = driver.acquire("shop", &scan_options()).await.map(compose);
    let shutdown = driver.source_shutdown();
    (result, shutdown)
}

#[tokio::test]
async fn bound_replication_pressure_validates_facts_round_trip_and_registered_outcomes() {
    let (boxed, shutdown) = acquire_replication(3, ReplicationMode::Normal).await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let boxed = boxed.unwrap();
    let pressure = boxed.pressure.as_ref().unwrap();
    let raw = pressure.native.replication.as_ref().unwrap();
    assert!(raw.is_valid());
    assert!(matches!(raw.context.clone().into_observation(), ObservationReadContext::Collector { .. }));
    assert!(raw.context.native().is_none());
    assert_eq!(raw.sources[0].state, SourceState::Collected);
    assert!(raw.sources[0].complete_scope);
    assert_eq!(raw.observations.len(), 2);
    let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AvailabilityGroup(remote))) = &raw.observations[1].fact
    else {
        panic!("expected availability group fact");
    };
    assert_eq!(remote.progress.recovery_lsn.as_deref(), Some("9999999999999999999999999"));
    assert_eq!(pressure.replicas.len(), 1);
    let facts: Vec<ReplicationFact> = raw.observations.iter().map(|obs| obs.fact.clone()).collect();
    let encoded = serde_json::to_vec(&facts).unwrap();
    assert_eq!(serde_json::from_slice::<Vec<ReplicationFact>>(&encoded).unwrap(), facts);

    let (nameless, _) = acquire_replication(3, ReplicationMode::WithoutNames).await;
    let nameless = nameless.unwrap();
    let raw = nameless.pressure.as_ref().unwrap().native.replication.as_ref().unwrap();
    assert_eq!((raw.observations.len(), raw.sources[0].state), (2, SourceState::Partial));
    let said = nameless.sources.iter().find(|source| source.source == sources::REPLICATION.name).unwrap();
    assert!(format!("{said:?}").contains("VIEW ANY DEFINITION"), "{said:?}");

    let (mi, shutdown) = acquire_replication(8, ReplicationMode::Normal).await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let mi = mi.unwrap();
    let mi_pressure = mi.pressure.as_ref().unwrap();
    let raw = mi_pressure.native.replication.as_ref().unwrap();
    assert!(raw.is_valid());
    assert_eq!(raw.sources[0].state, SourceState::Collected);
    assert_eq!(raw.sources[1].state, SourceState::Unavailable);
    assert_eq!(raw.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!raw.sources[1].complete_scope);

    let (unavailable_mi, shutdown) = acquire_replication(8, ReplicationMode::AllUnavailable).await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let unavailable_mi = unavailable_mi.unwrap();
    let unregistered: Vec<_> = unavailable_mi
        .sources
        .iter()
        .map(|outcome| outcome.source.as_str())
        .filter(|id| {
            !culprit_core::source_id::ALL.contains(id) && !sources::ALL.iter().any(|source| source.name == *id)
        })
        .collect();
    assert!(unregistered.is_empty(), "unregistered scan outcomes: {unregistered:?}");

    let (unconfirmed, shutdown) = acquire_replication(8, ReplicationMode::Unconfirmed).await;
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
    assert_eq!(CollectionStop::from_error(&unconfirmed.unwrap_err()), CollectionStop::CancellationUnconfirmed);
}
