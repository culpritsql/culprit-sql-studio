//! Composed replication binding, export receipts and scope checks through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql_portable::capture::MssqlDataset;

use crate::registry::mssql::MssqlBinding;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::{
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::CaptureIdentity;
use culprit_model::{coverage::SourceState, error::ErrorCode};
use culprit_mssql::{
    read_sources::replication::GEO_REPLICATION_LINKS,
    row::{NativeRow, Val},
};
use culprit_mssql_provider::native_test_support::scripted::{
    self, instance_epoch, replace,
    replication::{
        AFTER, BEFORE, FINAL, LOCAL, Reply, authority, availability, geo, layout, pressure, primary, recheck,
        unavailable,
    },
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

const REMOTE: &str = "11111111-1111-1111-1111-111111111111";

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Replication),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    }
}

fn hyperscale_metadata(edition: &str, at: &str) -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("database_edition", Val::Text(edition.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text(at.into())),
        ("supported_columns", Val::Int(8)),
        ("local_state_columns", Val::Int(0)),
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

fn open_traced(
    replies: Vec<Reply>,
    req: &CollectionRequest,
) -> (Box<TelemetrySource>, std::sync::Arc<scripted::ReadTrace>) {
    let (provider, trace) = scripted::provider("fixture.invalid", 1433, Some(7), replies).unwrap();
    (MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(req)).unwrap(), trace)
}

fn open(replies: Vec<Reply>, req: &CollectionRequest) -> Box<TelemetrySource> {
    open_traced(replies, req).0
}

/// The replies of a server without a replica.
#[cfg(feature = "collector")]
pub(in crate::registry::mssql) fn without_replicas(edition: i64) -> Vec<Reply> {
    let families = match edition {
        5 => vec![Ok(vec![])],
        _ => vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![])],
    };
    complete(edition, families)
}

fn source(edition: i64, data: Vec<Reply>) -> Box<TelemetrySource> {
    open(complete(edition, data), &request())
}

fn complete(edition: i64, data: Vec<Reply>) -> Vec<Reply> {
    let mut replies = authority(edition, BEFORE);
    if edition == 5 {
        replies.push(Ok(vec![pressure()]));
    }
    replies.extend(data);
    if edition == 5 {
        replies.push(Ok(vec![hyperscale_metadata("General Purpose", AFTER)]));
    }
    replies.extend(recheck(edition, AFTER));
    replies.extend(recheck(edition, FINAL));
    replies
}

async fn drain(source: &mut TelemetrySource) -> Vec<TelemetryRecord> {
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
        assert_eq!(native.progress.log_send_queue_kb, Some(Counter::new(9_007_199_254_740_993)));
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
async fn selected_hyperscale_topology_reuses_original_header_and_final_witness_within_declared_total_budget() {
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:01:59Z")]));
    replies.push(Ok(vec![hyperscale_topology(1)]));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![hyperscale_metadata("Hyperscale", "2020-01-01T06:02:03Z")]));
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
