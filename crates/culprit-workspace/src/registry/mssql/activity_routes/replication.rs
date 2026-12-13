//! Composed replication binding, export receipts and scope checks through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use crate::registry::mssql::MssqlBinding;
use culprit_core::{
    TelemetryProvider,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{CaptureIdentity, error_detail::CollectionStop};
use culprit_model::{
    coverage::SourceState,
    error::{Error, ErrorCode},
};
use culprit_mssql::{
    read_sources::replication::GEO_REPLICATION_LINKS,
    replication::samples::MSSQL_AZURE_REPLICA_STATE_SOURCE,
    row::{NativeRow, Val},
};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, cache as cache_fixture, database_context, instance_epoch, instance_metadata, replace,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

type Reply = std::result::Result<Vec<NativeRow>, ScriptError>;

const BEFORE: &str = "2020-01-01T06:01:58Z";
const AFTER: &str = "2020-01-01T06:02:01Z";
const FINAL: &str = "2020-01-01T06:02:02Z";
const ID: &str = "11111111-2222-3333-4444-555555555555";
const LOCAL: &str = "91487244-730d-4b83-8e49-d482241c7288";
const REMOTE: &str = "11111111-1111-1111-1111-111111111111";
const LOCAL_STATE_COLUMNS: i64 = 36;

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Replication),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    }
}

fn unavailable(number: i64) -> NativeRow {
    NativeRow::of(&[("replication_source_error", Val::Int(number))])
}

fn layout(enabled: Val, lag: i64) -> NativeRow {
    NativeRow::of(&[
        ("hadr_enabled", enabled),
        ("lag_column", Val::Int(lag)),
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
    ])
}

fn availability() -> NativeRow {
    NativeRow::of(&[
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
    ])
}

fn primary() -> NativeRow {
    replace(
        &availability(),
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
    )
}

fn geo() -> NativeRow {
    NativeRow::of(&[
        ("link_id", Val::Text(ID.into())),
        ("partner_server", Val::Text("replica.example".into())),
        ("partner_database", Val::Text("shop".into())),
        ("role", Val::Int(0)),
        ("native_role", Val::Text("PRIMARY".into())),
        ("secondary_allow_connections", Val::Int(2)),
        ("native_secondary_allow_connections", Val::Text("All".into())),
        ("state", Val::Int(2)),
        ("native_state", Val::Text("CATCH_UP".into())),
        ("lag_seconds", Val::Int(3)),
        ("last_replication_at", Val::Text("2020-01-01T01:00:00+01:00".into())),
        ("last_commit_at", Val::Text("2020-01-01T01:00:00.1234567+01:00".into())),
    ])
}

fn hyperscale_metadata(edition: &str, at: &str, local: bool) -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("database_edition", Val::Text(edition.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text(at.into())),
        ("supported_columns", Val::Int(8)),
        ("local_state_columns", Val::Int(if local { LOCAL_STATE_COLUMNS } else { 0 })),
    ])
}

fn hyperscale_topology(role: u8) -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("topology_present", Val::Int(1)),
        ("replica_id", Val::Text(REMOTE.into())),
        ("replica_server_name", Val::Text("logical-server.fixture.invalid".into())),
        ("replica_database_name", Val::Text("app".into())),
        ("is_local", Val::Int(0)),
        ("replica_role", Val::Int(i64::from(role))),
        ("native_role", Val::Text("NATIVE ROLE".into())),
        ("local_database_id", Val::Int(70)),
        ("parent_replica_id", if role == 1 { Val::Text(LOCAL.into()) } else { Val::Null }),
    ])
}

fn azure_local_state() -> NativeRow {
    let base = availability();
    let keep = [
        "is_primary",
        "state",
        "native_state",
        "mode",
        "native_mode",
        "is_commit_participant",
        "database_state",
        "native_database_state",
        "is_suspended",
        "suspend_reason",
        "synchronization_health",
        "native_synchronization_health",
        "native_suspend_reason",
        "log_send_queue_kb",
        "redo_queue_kb",
        "log_send_rate_kb_per_second",
        "redo_rate_kb_per_second",
        "secondary_lag_seconds",
        "filestream_send_rate_kb_per_second",
        "low_water_mark_for_ghosts",
        "recovery_lsn",
        "truncation_lsn",
        "last_sent_lsn",
        "last_received_lsn",
        "last_hardened_lsn",
        "last_redone_lsn",
        "end_of_log_lsn",
        "last_commit_lsn",
        "last_sent_without_offset",
        "last_received_without_offset",
        "last_hardened_without_offset",
        "last_redone_without_offset",
        "last_commit_without_offset",
        "database_id",
        "group_id",
        "group_database_id",
        "replica_id",
        "is_local",
    ];
    let mut fields = base
        .columns()
        .filter(|(name, _)| keep.contains(name))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("state_present", Val::Int(1)),
    ]);
    replace(
        &NativeRow::of(&fields),
        &[
            ("replica_id", Val::Text(LOCAL.into())),
            ("database_id", Val::Int(7)),
            ("is_local", Val::Int(1)),
            ("group_id", Val::Null),
            ("group_database_id", Val::Null),
            ("mode", Val::Null),
            ("native_mode", Val::Null),
            ("redo_queue_kb", Val::Int(0)),
        ],
    )
}

fn authority(edition: i64, at: &str) -> Vec<Reply> {
    let platform =
        replace(&instance_metadata(), &[("edition", Val::Int(edition)), ("observed_at", Val::Text(at.into()))]);
    let database = replace(&database_context(edition), &[("observed_at", Val::Text(at.into()))]);
    let mut replies = vec![Ok(vec![platform])];
    if edition != 5 {
        replies.push(Ok(vec![instance_epoch(100)]));
    }
    replies.push(Ok(vec![database]));
    replies
}

fn recheck(edition: i64, at: &str) -> Vec<Reply> {
    let mut replies = authority(edition, at);
    if edition == 5 {
        let _ = replies.remove(0);
    }
    replies
}

fn pressure() -> NativeRow {
    replace(&cache_fixture::pressure(), &[("observed_at", Val::Text("2020-01-01T06:01:59Z".into()))])
}

fn open_traced(
    replies: Vec<Reply>,
    req: &CollectionRequest,
) -> (Box<dyn TelemetrySource>, std::sync::Arc<scripted::ReadTrace>) {
    let (provider, trace) = scripted::provider("fixture.invalid", 1433, Some(7), replies).unwrap();
    (MssqlBinding(provider).telemetry_source(culprit_core::TelemetryRequest::Ordinary(req)).unwrap(), trace)
}

fn open(replies: Vec<Reply>, req: &CollectionRequest) -> Box<dyn TelemetrySource> {
    open_traced(replies, req).0
}

fn source(edition: i64, data: Vec<Reply>) -> Box<dyn TelemetrySource> {
    let mut replies = authority(edition, BEFORE);
    if edition == 5 {
        replies.push(Ok(vec![pressure()]));
    }
    replies.extend(data);
    if edition == 5 {
        replies.push(Ok(vec![hyperscale_metadata("General Purpose", AFTER, false)]));
    }
    replies.extend(recheck(edition, AFTER));
    replies.extend(recheck(edition, FINAL));
    open(replies, &request())
}

async fn drain(source: &mut dyn TelemetrySource) -> Vec<TelemetryRecord> {
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ReplicationSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("bounded replication page")
        };
        rows.extend(records);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    rows
}

#[tokio::test]
async fn boxed_and_managed_instance_snapshots_export_the_same_native_ag_reader_with_exact_scope_and_receipts() {
    let roster = culprit_portable_roster::builtin_roster();
    for edition in [3, 8] {
        let hadr = if edition == 8 { Val::Null } else { Val::Int(1) };
        let mut data = vec![Ok(vec![layout(hadr, 1)]), Ok(vec![primary(), availability()])];
        if edition == 8 {
            data.push(Ok(vec![geo()]));
        }
        let mut source = source(edition, data);
        assert_eq!(source.query_count(), 0, "constructor does no native work");
        let description = source.describe().await.unwrap();
        assert!(description.partition.is_qualified());
        assert!(matches!(description.partition, SourcePartition::InstanceLocal { .. }));
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.dataset, SnapshotDataset::Replication);
        assert_eq!(snapshot.records, if edition == 8 { 3 } else { 2 });
        assert_eq!(snapshot.sources.len(), if edition == 8 { 2 } else { 1 });
        assert!(snapshot.sources.iter().all(|coverage| coverage.complete_scope));
        let rows = drain(&mut *source).await;
        let capture = CaptureIdentity { observation_id: "controlled-replication".into(), revision: None };
        for row in &rows {
            let exported = ExportedRecord::new_in(
                &description,
                &capture,
                row.clone(),
                roster.require(&description.target.engine()).unwrap(),
            )
            .unwrap();
            assert!(exported.record_id.is_some());
        }
        let TelemetryRecord::Replication(remote) = &rows[1] else { panic!() };
        let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AvailabilityGroup(native))) = &remote.fact else {
            panic!()
        };
        assert_eq!(native.progress.log_send_queue_kb.as_deref(), Some("9007199254740993"));
        assert_eq!(native.is_local, Some(false));
        assert_eq!(native.progress.is_primary, Some(false));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), if edition == 8 { 12 } else { 11 });
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn azure_geo_uses_its_original_member_and_pressure_guard_without_ag_sql_or_primary_role_fabrication() {
    let roster = culprit_portable_roster::builtin_roster();
    let secondary =
        replace(&geo(), &[("role", Val::Int(1)), ("lag_seconds", Val::Null), ("last_replication_at", Val::Null)]);
    let mut source = source(5, vec![Ok(vec![secondary])]);
    let description = source.describe().await.unwrap();
    assert!(description.partition.is_qualified());
    let rows = drain(&mut *source).await;
    let TelemetryRecord::Replication(row) = &rows[0] else { panic!() };
    assert_eq!(row.source, GEO_REPLICATION_LINKS.id);
    let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::GeoLink(link))) = &row.fact else { panic!() };
    assert_eq!(link.role, Some(1));
    assert!(link.lag_seconds.is_none() && link.last_replication_at.is_none());
    let capture = CaptureIdentity { observation_id: "controlled-geo".into(), revision: None };
    let mut wrong_source = rows[0].clone();
    let TelemetryRecord::Replication(row) = &mut wrong_source else { panic!() };
    row.source = "another-native-family".into();
    assert!(
        ExportedRecord::new_in(
            &description,
            &capture,
            wrong_source,
            roster.require(&description.target.engine()).unwrap(),
        )
        .is_err()
    );
    let mut wrong_dataset = description.clone();
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mssql(MssqlFact::MssqlReplicationScope { .. })),
        ..
    } = &mut wrong_dataset.observation
    else {
        panic!()
    };
    snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters));
    assert!(
        ExportedRecord::new_in(
            &wrong_dataset,
            &capture,
            rows[0].clone(),
            roster.require(&wrong_dataset.target.engine()).unwrap(),
        )
        .is_err()
    );
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn independent_mi_permission_failures_preserve_readable_facts_and_the_original_unavailable_outcome() {
    let denied = Ok(vec![unavailable(229)]);
    let mut source = source(8, vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()]), denied]);
    let description = source.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 2);
    assert_eq!(snapshot.sources[0].state, SourceState::Collected);
    assert_eq!(snapshot.sources[1].state, SourceState::Unavailable);
    assert_eq!(snapshot.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!snapshot.sources[1].complete_scope);
    assert_eq!(drain(&mut *source).await.len(), 2);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn empty_and_denied_sources_remain_distinct_even_with_zero_visible_links() {
    for failed in [false, true] {
        let reply = if failed { Ok(vec![unavailable(229)]) } else { Ok(vec![]) };
        let mut source = source(5, vec![reply]);
        let description = source.describe().await.unwrap();
        let snapshot = description.observation.snapshot().unwrap();
        assert_eq!(snapshot.records, 0);
        assert_eq!(snapshot.sources[0].state, if failed { SourceState::Unavailable } else { SourceState::Empty });
        assert_eq!(snapshot.sources[0].complete_scope, !failed);
        assert!(drain(&mut *source).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_member_epoch_change_reports_changed_completion() {
    let mut replies = authority(3, BEFORE);
    replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
    replies.extend(recheck(3, AFTER));
    let mut final_context = recheck(3, FINAL);
    final_context[1] = Ok(vec![instance_epoch(101)]);
    replies.extend(final_context);
    let (mut source, trace) = open_traced(replies, &request());
    trace.unconfirmed_shutdown();
    source.describe().await.unwrap();
    drain(&mut *source).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn missing_native_owner_information_retains_positive_rows_only_with_partial_qualification() {
    let mut replies = authority(3, BEFORE);
    replies[1] = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "controlled epoch permission")));
    replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
    let mut after = recheck(3, AFTER);
    after[1] = Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "controlled epoch permission")));
    replies.extend(after);
    let mut source = open(replies, &request());
    let description = source.describe().await.unwrap();
    let records = drain(&mut *source).await;
    assert_eq!(records.len(), 2);
    assert!(!description.partition.is_qualified());
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.sources[0].state, SourceState::Partial);
    assert_eq!(snapshot.sources[0].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!snapshot.sources[0].complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn selected_hyperscale_topology_reuses_original_header_and_final_witness_within_declared_total_budget() {
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:01:59Z", false)]));
    replies.push(Ok(vec![hyperscale_topology(1)]));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:02:03Z", false)]));
    let mut source = open(replies, &request());
    assert_eq!(source.query_count(), 0);
    let original = source.describe().await.unwrap();
    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::MssqlReplicationScope { scope, database_writable, .. })),
        ..
    } = &original.observation
    else {
        panic!()
    };
    assert_eq!(scope.database_id, 7);
    assert!(*database_writable);
    let rows = drain(&mut *source).await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| matches!(row, TelemetryRecord::Replication(point) if point.fits_source(&original))));
    let point = rows
        .iter()
        .find_map(|row| match row {
            TelemetryRecord::Replication(ReplicationObservation {
                fact: ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::HyperscaleReplica(point))),
                ..
            }) => Some(point),
            _ => None,
        })
        .unwrap();
    assert_eq!(point.parent_replica_id.as_deref(), Some(scope.replica_id.as_str()));
    let snapshot = ReplicationSnapshot::from_source(
        &original,
        rows.iter()
            .map(|row| {
                let TelemetryRecord::Replication(row) = row else { panic!() };
                row.clone()
            })
            .collect(),
    )
    .unwrap();
    assert!(snapshot.is_valid());
    assert_eq!(snapshot.sources[1].state, SourceState::Partial);
    assert!(!snapshot.sources[1].complete_scope);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 9);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn topology_final_role_or_scope_drift_refuses_completion_without_new_read_or_healing() {
    for changed in ["observer_replica_id", "selected_database_id", "updateability", "observed_at"] {
        let mut replies = authority(5, BEFORE);
        replies.push(Ok(vec![pressure()]));
        replies.push(Ok(vec![]));
        replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:01:59Z", false)]));
        replies.push(Ok(vec![hyperscale_topology(1)]));
        replies.extend(recheck(5, AFTER));
        replies.extend(recheck(5, FINAL));
        let value = match changed {
            "selected_database_id" => Val::Int(8),
            "updateability" => Val::Text("READ_ONLY".into()),
            "observed_at" => Val::Text(BEFORE.into()),
            _ => Val::Text("11111111-1111-1111-1111-111111111111".into()),
        };
        replies.push(Ok(vec![replace(
            &hyperscale_metadata("Hyperscale", "2020-01-01T06:02:03Z", false),
            &[(changed, value)],
        )]));
        let mut source = open(replies, &request());
        source.describe().await.unwrap();
        drain(&mut *source).await;
        assert!(source.finish().await.is_err(), "{changed}");
        assert_eq!(source.query_count(), 9);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn selected_topology_intersects_stricter_total_query_caps_and_keeps_final_native_proof_mandatory() {
    for total in [9, 10] {
        let mut replies = authority(5, BEFORE);
        replies.push(Ok(vec![pressure()]));
        replies.push(Ok(vec![geo()]));
        replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:01:59Z", false)]));
        replies.push(Ok(vec![hyperscale_topology(1)]));
        replies.extend(recheck(5, AFTER));
        replies.extend(recheck(5, FINAL));
        replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:02:03Z", false)]));
        let mut req = request();
        req.budget.max_queries = total;
        let mut source = open(replies, &req);
        source.describe().await.unwrap();
        drain(&mut *source).await;
        if total == 9 {
            assert_eq!(CollectionStop::from_error(&source.finish().await.err().unwrap()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 8);
        } else {
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 9);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn azure_local_state_and_topology_share_one_original_schema_final_witness_and_strict_total_budget() {
    for total in [10, 11] {
        let mut replies = authority(5, BEFORE);
        replies.push(Ok(vec![pressure()]));
        replies.push(Ok(vec![geo()]));
        replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:01:59Z", true)]));
        replies.push(Ok(vec![hyperscale_topology(1)]));
        replies.push(Ok(vec![azure_local_state()]));
        replies.extend(recheck(5, AFTER));
        replies.extend(recheck(5, FINAL));
        replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:02:03Z", true)]));
        let mut req = request();
        req.budget.max_queries = total;
        let mut source = open(replies, &req);
        let original = source.describe().await.unwrap();
        let records = drain(&mut *source).await;
        assert_eq!(records.len(), 3);
        let snapshot = ReplicationSnapshot::from_source(
            &original,
            records
                .iter()
                .map(|row| {
                    let TelemetryRecord::Replication(row) = row else { panic!() };
                    row.clone()
                })
                .collect(),
        )
        .unwrap();
        assert!(snapshot.is_valid());
        assert_eq!(snapshot.sources.len(), 3);
        let state = records
            .iter()
            .find_map(|row| match row {
                TelemetryRecord::Replication(ReplicationObservation {
                    fact: ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AzureReplicaState(point))),
                    ..
                }) => Some(point),
                _ => None,
            })
            .unwrap();
        assert!(state.group_id.is_none() && state.group_database_id.is_none());
        assert_eq!(state.database_id, 7);
        assert!(state.is_local);
        if total == 10 {
            assert_eq!(CollectionStop::from_error(&source.finish().await.err().unwrap()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 9);
        } else {
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 10);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn completed_local_state_permission_failure_preserves_other_replication_families_and_original_final_authority() {
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:01:59Z", true)]));
    replies.push(Ok(vec![hyperscale_topology(1)]));
    replies.push(Ok(vec![unavailable(229)]));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:02:03Z", true)]));
    let mut source = open(replies, &request());
    let original = source.describe().await.unwrap();
    let rows = drain(&mut *source).await;
    assert_eq!(rows.len(), 2);
    let coverage = &original.observation.snapshot().unwrap().sources[2];
    assert_eq!(coverage.source, MSSQL_AZURE_REPLICA_STATE_SOURCE);
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
