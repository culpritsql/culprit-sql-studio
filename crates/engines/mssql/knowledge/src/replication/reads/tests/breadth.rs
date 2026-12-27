use crate::replication::reads::fixture::{availability, geo, layout, observed, primary, unavailable};
use crate::replication::reads::selection::read_selected;
use crate::replication::reads::{Selection, read};
use crate::replication::samples::OwnedSample;
use crate::resources::scan_pressure::PressureReadings;
use crate::row::{NativeRow, Val, replace};
use crate::scan::areas::replication::collect_from;
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::catalog::{REPLICA_SETTING, Setting};
use culprit_model::{Counter, Coverage, ErrorCode, SourceState};
use culprit_protocol::{CollectionStop, ObservationReadContext, SourceShutdown};

#[tokio::test]
async fn database_group_and_replica_scopes_retain_exact_native_positions_clocks_and_connection_metadata() {
    let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![availability()])]);
    let rows = observed(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.unwrap());
    let OwnedSample::Availability(row) = &rows[0] else { panic!() };
    assert_eq!(row.database_id, Some(5));
    assert_eq!(row.database_name.as_deref(), Some("shop"));
    assert_eq!(row.progress.recovery_lsn.as_deref(), Some("9999999999999999999999999"));
    assert_eq!(row.progress.last_sent_lsn.as_deref(), Some("9007199254740993"));
    assert_eq!(row.progress.last_hardened_lsn.as_deref(), Some("0"));
    assert!(row.progress.truncation_lsn.is_none() && row.progress.last_received_without_offset.is_none());
    assert_eq!(row.progress.last_sent_without_offset.as_deref(), Some("2020-01-01T01:00:00.0030000"));
    assert_eq!(row.progress.filestream_send_rate_kb_per_second, Some(Counter::new(0)));
    assert_eq!(row.progress.is_commit_participant, Some(false));
    assert_eq!(row.progress.database_state, Some(0));
    let group = row.group.as_ref().unwrap();
    assert!(group.catalog_observed && group.state_observed);
    assert_eq!(group.synchronization_health, Some(1), "group rollup is not this database's synchronization health");
    assert_eq!(row.progress.synchronization_health, Some(0));
    assert!(group.secondary_recovery_health.is_none(), "primary-side unknowns remain unknown");
    assert_eq!(group.configuration_sequence, Some(Counter::new(9_007_199_254_740_993)));
    let replica = row.replica.as_ref().unwrap();
    assert_eq!(replica.connected_state, Some(0));
    assert_eq!(replica.operational_state, None, "remote operational state is not borrowed from the local primary");
    assert_eq!(replica.last_connect_error_number, Some(35206));
    assert_eq!(replica.last_connect_error_without_offset.as_deref(), Some("2020-01-01T00:59:00.0030000"));
    assert_eq!(replica.secondary_role_allow_connections, Some(1));
    assert!(replica.endpoint_url.as_ref().unwrap().contains("native-replica.invalid"));
    assert_eq!(reader.calls.len(), 2, "existing layout plus one shared native fact query");
    let sql = &reader.calls[1].sql;
    assert!(sql.contains("WHERE drs.database_id=DB_ID()"));
    assert!(sql.contains("ars.replica_id=drs.replica_id AND ars.group_id=drs.group_id"));
    assert!(sql.contains("ags.group_id=drs.group_id"));
    assert!(sql.contains("CONVERT(varchar(25),drs.recovery_lsn)"));
    assert!(!sql.contains("last_connect_error_description"));
    assert!(!sql.contains("quorum_commit") && !sql.contains("write_lease_remaining_ticks"));
    let serialized = serde_json::to_vec(row).unwrap();
    assert_eq!(
        serde_json::from_slice::<crate::replication::samples::AvailabilityReplicaSample>(&serialized).unwrap(),
        **row
    );
}

#[tokio::test]
async fn optional_versioned_columns_are_decided_before_the_native_read_without_schema_retry() {
    let absent = replace(
        &layout(Val::Int(1), 1),
        &[
            ("distributed_column", Val::Int(0)),
            ("basic_column", Val::Int(0)),
            ("dtc_column", Val::Int(0)),
            ("database_failover_column", Val::Int(0)),
            ("cluster_column", Val::Int(0)),
            ("required_secondaries_column", Val::Int(0)),
            ("sequence_column", Val::Int(0)),
            ("seeding_column", Val::Int(0)),
            ("read_write_routing_column", Val::Int(0)),
        ],
    );
    let row = replace(
        &availability(),
        &[
            ("group_is_distributed", Val::Null),
            ("group_is_basic", Val::Null),
            ("group_dtc_support", Val::Null),
            ("group_database_failover", Val::Null),
            ("group_cluster_type", Val::Null),
            ("group_native_cluster_type", Val::Null),
            ("group_required_secondaries", Val::Null),
            ("group_configuration_sequence", Val::Null),
            ("replica_seeding_mode", Val::Null),
            ("replica_native_seeding_mode", Val::Null),
            ("replica_read_write_routing_url", Val::Null),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![absent]), Ok(vec![row])]);
    let rows = observed(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.unwrap());
    assert_eq!(reader.calls.len(), 2);
    let sql = &reader.calls[1].sql;
    for unsupported in [
        "ag.is_distributed",
        "ag.basic_features",
        "ag.dtc_support",
        "ag.db_failover",
        "ag.cluster_type",
        "ag.required_synchronized_secondaries_to_commit",
        "ag.sequence_number",
        "ar.seeding_mode",
        "ar.read_write_routing_url",
    ] {
        assert!(!sql.contains(unsupported), "unsupported column {unsupported} must not be bound by SQL Server");
    }
    let OwnedSample::Availability(row) = &rows[0] else { panic!() };
    assert!(row.group.as_ref().unwrap().is_distributed.is_none());
    assert!(row.replica.as_ref().unwrap().seeding_mode.is_none());
    assert!(row.progress.last_sent_lsn.is_some(), "known older-layout fields remain available");
}

fn absent_context(row: &NativeRow, prefix: &str, except: &[&str]) -> NativeRow {
    NativeRow::of(
        &row.columns()
            .map(|(name, value)| {
                (name, if name.starts_with(prefix) && !except.contains(&name) { Val::Null } else { value.clone() })
            })
            .collect::<Vec<_>>(),
    )
}

#[tokio::test]
async fn hidden_group_and_replica_contexts_preserve_database_facts_without_complete_inventory_or_healthy_defaults() {
    let row = absent_context(&primary(), "group_", &["group_id", "group_database_id"]);
    let row = absent_context(&row, "replica_", &["replica_id"]);
    let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![row])]);
    let (records, sources) = read_selected(&mut reader, 3, 100).await.unwrap().into_records(true, None);
    assert_eq!(sources[0].state, SourceState::Partial);
    assert!(!sources[0].complete_scope);
    let row = &records[0];
    let OwnedSample::Availability(row) = &row.fact else { panic!() };
    assert!(row.group.is_none() && row.replica.is_none());
    assert_eq!(row.progress.last_commit_lsn.as_deref(), Some("41"));
    assert_eq!(reader.calls.len(), 2);
}

#[tokio::test]
async fn malformed_native_positions_clocks_or_context_identity_make_only_their_own_family_unavailable() {
    for (field, value) in [
        ("recovery_lsn", Val::Text("10000000000000000000000000".into())),
        ("last_sent_lsn", Val::Text("1e20".into())),
        ("last_hardened_lsn", Val::Text("00".into())),
        ("last_redone_lsn", Val::Int(42)),
        ("last_sent_without_offset", Val::Text("2020-01-01T01:00:00Z".into())),
        ("last_commit_without_offset", Val::Text("2020-01-01T01:00:00.000000001".into())),
        ("group_catalog_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
        ("replica_state_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
    ] {
        let mut reader = FakeRead::new(vec![
            Ok(vec![layout(Val::Null, 1)]),
            Ok(vec![replace(&availability(), &[(field, value)])]),
            Ok(vec![geo()]),
        ]);
        let (records, sources) = read_selected(&mut reader, 8, 100).await.unwrap().into_records(true, None);
        assert_eq!(sources[0].state, SourceState::Unavailable, "{field}");
        assert!(sources[0].refused.is_some(), "{field}");
        assert_eq!((sources[1].state, records.len()), (SourceState::Collected, 1), "{field}");
        assert_eq!(reader.calls.len(), 3, "the statement completed, so the session can read the geo links: {field}");
    }
}

#[tokio::test]
async fn geo_commit_and_read_access_are_available_on_secondary_without_primary_lag_or_clock_borrowing() {
    let row = replace(
        &geo(),
        &[
            ("role", Val::Int(1)),
            ("native_role", Val::Text("SECONDARY".into())),
            ("lag_seconds", Val::Null),
            ("last_replication_at", Val::Null),
            ("secondary_allow_connections", Val::Int(0)),
            ("native_secondary_allow_connections", Val::Text("No".into())),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![row])]);
    let rows = observed(read(&mut reader, 5, Selection::GeoLinks, 100).await.unwrap());
    let OwnedSample::Geo(row) = &rows[0] else { panic!() };
    assert_eq!(row.last_commit_at.as_deref(), Some("2020-01-01T00:00:00.123456700Z"));
    assert_eq!(row.secondary_allow_connections, Some(0));
    assert!(row.lag_seconds.is_none() && row.last_replication_at.is_none());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn scan_retains_the_same_raw_read_with_actual_family_visibility_but_no_borrowed_native_owner() {
    let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
    let mut settings: Vec<Setting> = Vec::new();
    let mut pressure = Some(PressureReadings::default());
    let _coverage = collect_from(&mut reader, 3, "controlled permission guidance", &mut settings, &mut pressure).await;
    let pressure = pressure.as_ref().unwrap();
    let raw = pressure.replication.as_ref().unwrap();
    assert!(matches!(&raw.context, ObservationReadContext::Collector { .. }));
    assert!(raw.context.native().is_none());
    assert_eq!(raw.sources[0].state, SourceState::Collected);
    assert!(raw.sources[0].complete_scope, "native query visibility is independent of process identity authority");
    assert_eq!(raw.observations.len(), 2);
    let OwnedSample::Availability(remote) = &raw.observations[1].fact else { panic!() };
    assert_eq!(remote.progress.recovery_lsn.as_deref(), Some("9999999999999999999999999"));
    assert_eq!(pressure.base.replicas.len(), 1);
    assert_eq!(reader.calls.len(), 2);
    assert_eq!(reader.closed, 1);
}

#[tokio::test]
async fn unconfirmed_scan_shutdown_publishes_neither_native_facts_nor_legacy_metrics_or_secondary_role() {
    let secondary = replace(&availability(), &[("is_local", Val::Int(1))]);
    for fail_read in [false, true] {
        let reply =
            if fail_read { Err(ReadError::Stopped(CollectionStop::TimedOut)) } else { Ok(vec![secondary.clone()]) };
        let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), reply]);
        reader.shutdown = SourceShutdown::Unconfirmed;
        let mut settings: Vec<Setting> = Vec::new();
        let mut pressure = Some(PressureReadings::default());
        let coverage =
            collect_from(&mut reader, 3, "controlled permission guidance", &mut settings, &mut pressure).await;
        let pressure = pressure.as_ref().unwrap();
        assert!(pressure.replication.is_none() && pressure.base.replicas.is_empty());
        assert!(settings.iter().all(|setting| setting.name != REPLICA_SETTING));
        assert!(coverage.outcomes().iter().any(
            |source| source.source == crate::sources::REPLICATION.name && source.state == SourceState::Unavailable
        ));
        assert_eq!(reader.calls.len(), 2);
        assert_eq!(reader.closed, 1);
    }
}

#[tokio::test]
async fn confirmed_scan_preserves_a_failed_native_family_and_the_other_family_without_more_reads() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![layout(Val::Null, 1)]),
        Ok(vec![primary(), availability()]),
        Ok(vec![unavailable(229)]),
    ]);
    let mut settings: Vec<Setting> = Vec::new();
    let mut pressure = Some(PressureReadings::default());
    let _coverage = collect_from(&mut reader, 8, "controlled permission guidance", &mut settings, &mut pressure).await;
    let pressure = pressure.as_ref().unwrap();
    let raw = pressure.replication.as_ref().unwrap();
    assert_eq!(raw.sources[0].state, SourceState::Collected);
    assert_eq!(raw.sources[1].state, SourceState::Unavailable);
    assert_eq!(raw.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!raw.sources[1].complete_scope);
    assert_eq!(raw.observations.len(), 2);
    assert_eq!(pressure.base.replicas.len(), 1);
    assert_eq!(reader.calls.len(), 3);
    assert_eq!(reader.closed, 1);
}

/// Whether a scan says which right the login lacks for this source.
fn closes(coverage: &Coverage, source: &culprit_model::Source) -> bool {
    let named = |closed: &culprit_model::ClosedSources| closed.right.names().is_some();
    coverage.closed().iter().any(|closed| named(closed) && closed.sources.iter().any(|one| one.source == source.name))
}

#[tokio::test]
async fn unconfirmed_scan_records_registered_failures_for_both_unavailable_replication_families() {
    let mut reader = FakeRead::new(vec![Ok(vec![unavailable(229)]), Ok(vec![unavailable(229)])]);
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut settings: Vec<Setting> = Vec::new();
    let mut pressure = Some(PressureReadings::default());
    let coverage = collect_from(&mut reader, 8, "controlled permission guidance", &mut settings, &mut pressure).await;
    let outcomes = coverage.outcomes();

    for source in [&crate::sources::AVAILABILITY_GROUP_STATE, &crate::sources::GEO_REPLICATION_LINKS] {
        assert_eq!(outcomes.iter().find(|o| o.source == source.name).unwrap().state, SourceState::Unavailable);
        assert!(closes(&coverage, source));
    }
    let unregistered: Vec<_> = outcomes
        .iter()
        .map(|outcome| outcome.source.as_str())
        .filter(|id| !crate::sources::ALL.iter().any(|source| source.name == *id))
        .collect();
    assert!(unregistered.is_empty(), "unregistered scan outcomes: {unregistered:?}");
}

#[tokio::test]
async fn unconfirmed_shutdown_keeps_the_existing_native_family_failure_without_publishing_other_family_facts() {
    let secondary = replace(&availability(), &[("is_local", Val::Int(1))]);
    let mut reader =
        FakeRead::new(vec![Ok(vec![layout(Val::Null, 1)]), Ok(vec![secondary]), Ok(vec![unavailable(229)])]);
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut settings: Vec<Setting> = Vec::new();
    let mut pressure = Some(PressureReadings::default());
    let coverage = collect_from(&mut reader, 8, "controlled permission guidance", &mut settings, &mut pressure).await;
    let pressure = pressure.as_ref().unwrap();
    assert!(pressure.replication.is_none());
    assert!(pressure.base.replicas.is_empty());
    assert!(settings.iter().all(|setting| setting.name != REPLICA_SETTING));
    let outcomes = coverage.outcomes();
    assert!(closes(&coverage, &crate::sources::GEO_REPLICATION_LINKS));
    let (_, _, notes) = coverage.finish();
    for source in [Selection::GeoLinks.source(), crate::sources::REPLICATION.name] {
        assert!(outcomes.iter().any(|outcome| outcome.source == source && outcome.state == SourceState::Unavailable));
    }
    assert!(notes.iter().any(|note| note.collector == crate::sources::REPLICATION.name
        && note.message.text() == CollectionStop::CancellationUnconfirmed.error().message));
    assert_eq!(reader.calls.len(), 3);
    assert_eq!(reader.closed, 1);
}
