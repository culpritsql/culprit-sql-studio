use super::fixture::{database, options, scoped, server, target};
use super::*;
use crate::probe::reads::QueryStoreProbe;
use crate::query_store::options::OptionNature;
use crate::row::{NativeRow, Val, replace};
use crate::scan::areas::settings::{collect_with, retain_properties};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::{Coverage, SourceState, catalog::READ_ONLY_SETTING};
use culprit_protocol::SourceShutdown;

mod probe_coverage;
mod query_store;

#[tokio::test]
async fn configured_effective_secondary_and_native_defaults_keep_their_own_meaning() {
    let mut reader = FakeRead::new(vec![Ok(vec![scoped()]), Ok(vec![server()])]);
    let scoped = read(&mut reader, Kind::Scoped, 100).await.unwrap().remove(0);
    assert_eq!(scoped.value.as_deref(), Some("9007199254740993"));
    assert_eq!(scoped.value_for_secondary, None);
    assert_eq!(scoped.native_is_default, Some(true));
    assert_eq!(scoped.engine_default, None);
    assert_eq!(scoped.default_value(), Some("9007199254740993"));
    assert!(scoped.is_valid());
    let server = read(&mut reader, Kind::Server, 100).await.unwrap().remove(0);
    assert_eq!(server.value.as_deref(), Some("8"));
    assert_eq!(server.value_in_use.as_deref(), Some("0"));
    assert_eq!(server.catalog.scope(), culprit_model::MeasurementScope::Server);
    assert_eq!(server.native_is_default, None);
    assert_eq!(server.engine_default.as_deref(), Some("0"));
    assert_eq!(server.default_value(), Some("0"));
    assert!(server.is_valid());
    assert_eq!(server.application().unwrap().value, "0");
    let mut unknown = server;
    unknown.value_in_use = None;
    assert!(unknown.application().is_none(), "pending configuration cannot stand in for an unknown active value");
}
#[test]
fn a_server_is_asked_for_every_family_and_azure_sql_database_for_none_of_a_server() {
    let expected = Kind::ALL
        .map(current_query)
        .into_iter()
        .chain([Kind::Database, Kind::Scoped, Kind::QueryStore].map(|kind| query(kind, "")));
    assert_eq!(statements(), expected.collect::<Vec<_>>());
}
#[test]
fn query_store_configuration_is_not_confused_with_changing_state_or_storage() {
    let values = query_store_options(&replace(&options(), &[("capture_policy_execution_count", Val::Null)])).unwrap();
    let get = |name| values.iter().find(|value| value.name == name).unwrap();
    assert_eq!(get("desired_state").nature, OptionNature::Configuration);
    assert_eq!(get("actual_state").nature, OptionNature::State);
    assert_eq!(get("current_storage_size_mb").nature, OptionNature::Measurement);
    assert_eq!(values.len(), 21);
    assert!(values.iter().all(|value| !matches!(value.name.as_str(), "engine_edition" | "metadata_visibility")));
    assert_eq!(get("capture_policy_execution_count").value, None);
    assert!(get("capture_policy_execution_count").application().is_none());
    assert!(values.iter().all(SettingRow::is_valid));
}
#[tokio::test]
async fn native_default_flag_is_optional_without_schema_retries_or_null_to_zero_coercion() {
    let old_layout = NativeRow::of(&[
        ("name", Val::Text("MAXDOP".into())),
        ("value_text", Val::Null),
        ("secondary_value_text", Val::Null),
    ]);
    for (row, expected) in [(old_layout, None), (replace(&scoped(), &[("is_value_default", Val::Int(0))]), Some(false))]
    {
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        let values = read(&mut reader, Kind::Scoped, 100).await.unwrap();
        assert_eq!(values[0].native_is_default, expected);
        assert_eq!(values[0].engine_default, None);
        assert_eq!(values[0].default_value(), None);
        assert!(values[0].is_valid());
        assert_eq!(reader.calls.len(), 1);
    }
}
#[tokio::test]
async fn malformed_duplicate_or_oversized_native_results_never_become_complete_settings() {
    for (kind, rows, limit) in [
        (Kind::Database, vec![], 100),
        (Kind::Database, vec![database(), database()], 100),
        (Kind::Scoped, vec![scoped(), scoped()], 100),
        (Kind::Scoped, vec![replace(&scoped(), &[("is_value_default", Val::Int(2))])], 100),
        (Kind::Scoped, vec![replace(&scoped(), &[("value_text", Val::Text("x".repeat(16 * 1024 + 1)))])], 100),
        (Kind::Database, vec![database()], 1),
    ] {
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        assert!(read(&mut reader, kind, limit).await.is_err());
        assert_eq!(reader.calls.len(), 1, "no fallback native query");
    }
}
#[tokio::test]
async fn application_reuses_probe_options_and_reports_each_failed_source() {
    let mut reader = FakeRead::new(vec![Ok(vec![database()]), Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    let mut coverage = Coverage::default();
    let probe = QueryStoreProbe::Present(crate::probe::reads::QueryStoreState {
        actual: "READ_ONLY".into(),
        options: options(),
    });
    let values = collect_with(&mut reader, target(), true, &probe, &mut coverage, "test grant").await;
    assert_eq!(reader.calls.len(), 2, "no Query Store options reread or Azure server configuration read");
    assert_eq!(reader.closed, 1);
    assert!(values.settings.iter().any(|value| value.name == "compatibility_level"));
    assert!(values.settings.iter().any(|value| value.name == "query_store_options.actual_state"));
    let properties = values.database_properties.as_ref().unwrap();
    assert!(properties.is_valid());
    assert_eq!(properties.observation.as_ref().unwrap().compatibility_level, Some(160));
    assert!(
        !properties.context.native().unwrap().has_qualified_local_owner(),
        "a selected catalog row is not a process/member proof"
    );
    for (kind, expected) in [
        (Kind::Database, SourceState::Collected),
        (Kind::Scoped, SourceState::Unavailable),
        (Kind::Server, SourceState::NotApplicable),
        (Kind::QueryStore, SourceState::Collected),
    ] {
        assert_eq!(coverage.outcomes().iter().find(|row| row.source == kind.source().name).unwrap().state, expected);
    }
    assert_eq!(
        coverage.outcomes().iter().find(|row| row.source == crate::sources::SETTINGS.name).unwrap().state,
        SourceState::Partial
    );
}
/// The primary has MAXDOP 4. A database that is only set to read-only works by it too.
#[tokio::test]
async fn a_readable_replica_works_by_its_own_value_of_a_scoped_setting() {
    let own = Val::Text("1".into());
    for (role, set_to_read_only, for_replicas, works_by) in [
        ("READ_WRITE", 0, own.clone(), "4"),
        ("READ_ONLY", 0, own.clone(), "1"),
        ("READ_ONLY", 0, Val::Null, "4"),
        ("READ_ONLY", 1, own, "4"),
    ] {
        let role_here = [("updateability", Val::Text(role.into())), ("is_read_only", Val::Int(set_to_read_only))];
        let values = [("value_text", Val::Text("4".into())), ("secondary_value_text", for_replicas)];
        let rows = [replace(&database(), &role_here), replace(&scoped(), &values)];
        let mut reader = FakeRead::new(rows.map(|row| Ok(vec![row])).into());
        let (probe, mut coverage) = (QueryStoreProbe::UnsupportedVersion, Coverage::default());
        let read = collect_with(&mut reader, target(), true, &probe, &mut coverage, "test grant").await;
        let found = read.settings.iter().find(|setting| setting.name == "MAXDOP").unwrap();
        assert_eq!(found.value, works_by, "{role}, is_read_only {set_to_read_only}");
    }
}

#[tokio::test]
async fn unconfirmed_close_discards_every_provisional_native_setting_and_its_coverage() {
    let mut reader = FakeRead::new(vec![Ok(vec![database()]), Ok(vec![scoped()]), Ok(vec![server()])]);
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut coverage = Coverage::default();
    let values =
        collect_with(&mut reader, target(), false, &QueryStoreProbe::UnsupportedVersion, &mut coverage, "test grant")
            .await;
    assert_eq!(reader.calls.len(), 3);
    assert_eq!(reader.closed, 1);
    assert!(values.settings.is_empty());
    assert!(values.database_properties.as_ref().unwrap().observation.is_none());
    for kind in [Kind::Database, Kind::Scoped, Kind::Server] {
        let outcome = coverage.outcomes().into_iter().find(|row| row.source == kind.source().name).unwrap();
        assert_eq!(outcome.state, SourceState::Unavailable);
    }
}

#[tokio::test]
async fn uncertain_cancellation_blocks_further_native_reads_and_cannot_mark_the_family_complete() {
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))]);
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut coverage = Coverage::default();
    let values =
        collect_with(&mut reader, target(), false, &QueryStoreProbe::UnsupportedVersion, &mut coverage, "test grant")
            .await;
    assert!(values.settings.is_empty());
    assert!(values.database_properties.as_ref().unwrap().observation.is_none());
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(reader.closed, 1);
    assert_eq!(
        coverage.outcomes().iter().find(|row| row.source == crate::sources::SETTINGS.name).unwrap().state,
        SourceState::Unavailable
    );
}

#[tokio::test]
async fn terminal_settings_failures_preserve_the_actual_stop_and_do_not_dispatch_sibling_queries() {
    for stop in
        [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::ByteLimit, CollectionStop::SourceChanged]
    {
        let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(stop))]);
        let mut coverage = Coverage::default();
        let values = collect_with(
            &mut reader,
            target(),
            false,
            &QueryStoreProbe::UnsupportedVersion,
            &mut coverage,
            "test grant",
        )
        .await;
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.closed, 1);
        assert!(values.settings.is_empty());
        let properties = values.database_properties.unwrap();
        assert_eq!(properties.source.stopped, Some(stop));
        assert!(properties.observation.is_none());
        assert!(properties.context.native().is_none());
    }
}

#[tokio::test]
async fn a_foreign_selected_database_cannot_supply_property_values_for_the_configured_namespace() {
    let mut reader =
        FakeRead::new(vec![Ok(vec![replace(&database(), &[("database_name", Val::Text("foreign".into()))])])]);
    let mut coverage = Coverage::default();
    let values =
        collect_with(&mut reader, target(), false, &QueryStoreProbe::UnsupportedVersion, &mut coverage, "test grant")
            .await;
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(reader.closed, 1);
    assert!(values.database_properties.unwrap().observation.is_none());
    assert!(values.settings.is_empty());
}

#[tokio::test]
async fn auto_shrink_setting_reuses_the_original_property_point_without_guessing_a_missing_configuration() {
    for (native, expected) in [(Val::Bool(true), Some("1")), (Val::Bool(false), Some("0")), (Val::Null, None)] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&database(), &[("is_auto_shrink_on", native)])])]);
        let values = read(&mut reader, Kind::Database, 100).await.unwrap();
        let property = values.iter().find(|point| point.name == "is_auto_shrink_on").unwrap();
        assert_eq!(property.value.as_deref(), expected);
        assert_eq!(property.nature, OptionNature::Configuration);
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn standby_state_and_delayed_durability_configuration_reuse_the_same_original_nullable_catalog_point() {
    for (standby, description, expected_standby, expected_description) in [
        (Val::Bool(true), Val::Text("ALLOWED".into()), Some("1"), Some("ALLOWED")),
        (Val::Bool(false), Val::Text("FORCED".into()), Some("0"), Some("FORCED")),
        (Val::Null, Val::Null, None, None),
    ] {
        let native = replace(&database(), &[("is_in_standby", standby), ("delayed_durability_desc", description)]);
        let mut reader = FakeRead::new(vec![Ok(vec![native])]);
        let values = read(&mut reader, Kind::Database, 100).await.unwrap();
        let standby = values.iter().find(|value| value.name == "is_in_standby").unwrap();
        assert_eq!(standby.value.as_deref(), expected_standby);
        assert_eq!(standby.nature, OptionNature::State);
        let delayed = values.iter().find(|value| value.name == "delayed_durability_desc").unwrap();
        assert_eq!(delayed.value.as_deref(), expected_description);
        assert_eq!(delayed.nature, OptionNature::Configuration);
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn service_broker_setting_is_nullable_configuration_from_the_existing_catalog_point() {
    for (native, expected) in [(Val::Bool(true), Some("1")), (Val::Bool(false), Some("0")), (Val::Null, None)] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&database(), &[("is_broker_enabled", native)])])]);
        let values = read(&mut reader, Kind::Database, 100).await.unwrap();
        let broker = values.iter().find(|point| point.name == "is_broker_enabled").unwrap();
        assert_eq!(broker.value.as_deref(), expected);
        assert_eq!(broker.nature, OptionNature::Configuration);
        assert_eq!(broker.default_value(), None);
        assert_eq!(broker.native_is_default, None);
        assert_eq!(broker.engine_default, None);
        assert!(broker.is_valid());
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn catalog_features_and_replication_states_reuse_the_same_property_read_without_a_second_source() {
    for native in [Val::Bool(true), Val::Bool(false), Val::Null] {
        let changes = [
            "is_encrypted",
            "is_ledger_on",
            "is_change_feed_enabled",
            "is_published",
            "is_subscribed",
            "is_merge_published",
            "is_distributor",
            "is_accelerated_database_recovery_on",
        ]
        .map(|column| (column, native.clone()));
        let mut io = FakeRead::new(vec![Ok(vec![replace(&database(), &changes)])]);
        let values = read(&mut io, Kind::Database, 100).await.unwrap();
        let expected = match native {
            Val::Bool(value) => Some(u8::from(value).to_string()),
            Val::Null => None,
            _ => unreachable!(),
        };
        for (name, nature) in [
            ("is_encrypted", OptionNature::Configuration),
            ("is_ledger_on", OptionNature::Configuration),
            ("is_change_feed_enabled", OptionNature::Configuration),
            ("is_accelerated_database_recovery_on", OptionNature::Configuration),
            ("is_published", OptionNature::State),
            ("is_subscribed", OptionNature::State),
            ("is_merge_published", OptionNature::State),
            ("is_distributor", OptionNature::State),
        ] {
            let value = values.iter().find(|value| value.name == name).unwrap();
            assert_eq!(value.value, expected);
            assert_eq!(value.nature, nature);
        }
        let containment = values.iter().find(|value| value.name == "containment_desc").unwrap();
        assert_eq!(containment.value.as_deref(), Some("NONE"));
        assert_eq!(containment.nature, OptionNature::Configuration);
        assert_eq!(io.calls.len(), 1);
    }
}

#[test]
fn scan_properties_retain_the_original_role_and_catalog_points_in_one_native_interval() {
    use crate::catalog::database_properties::{DatabasePropertiesObservation, MssqlDatabaseReplicaRole};
    let mut point: DatabasePropertiesObservation = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/database-properties.native.json"
    )))
    .unwrap();
    point.local_replica_role =
        Some(MssqlDatabaseReplicaRole::NotInAvailabilityGroup { observed_at: "2020-01-01T12:00:00Z".into() });
    let mut coverage = Coverage::default();
    let read =
        retain_properties(target(), Ok(point.clone()), std::time::UNIX_EPOCH, std::time::UNIX_EPOCH, &mut coverage)
            .unwrap();
    assert!(read.is_valid());
    let context = read.context.native().unwrap();
    assert_eq!(context.observed_from, point.observed_from());
    assert_eq!(context.observed_until, point.observed_at);
    assert_eq!(read.observation.as_deref(), Some(&point));
    assert_eq!(read.source.records, 1);
}

/// Whoever sees that nobody can write has to see why. A copy is only read, too, but nobody set it so.
#[tokio::test]
async fn a_database_that_somebody_set_to_read_only_says_so_among_its_settings() {
    for (role, set_to_read_only, says) in
        [("READ_ONLY", 1, Some("on")), ("READ_ONLY", 0, None), ("READ_WRITE", 0, None)]
    {
        let here = [("updateability", Val::Text(role.into())), ("is_read_only", Val::Int(set_to_read_only))];
        let mut reader = FakeRead::new([replace(&database(), &here), scoped()].map(|row| Ok(vec![row])).into());
        let (probe, mut coverage) = (QueryStoreProbe::UnsupportedVersion, Coverage::default());
        let read = collect_with(&mut reader, target(), true, &probe, &mut coverage, "test grant").await;
        let said = read.settings.iter().find(|setting| setting.name == READ_ONLY_SETTING);
        assert_eq!(said.map(|setting| &*setting.value), says, "{role}, is_read_only {set_to_read_only}");
    }
}
