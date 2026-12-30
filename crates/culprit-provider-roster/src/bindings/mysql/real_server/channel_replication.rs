//! Owned SHOW conformance, not production cost qualification or proof of advancing/applying replication.
//! Setup, privileges and final container cleanup belong to dev/smoke-providers.py; no test mutates its fixture.
//! Row/page caps bound retained client evidence; they do not establish bounded server enumeration work for SHOW.
//! MySQL monitoring privilege: https://dev.mysql.com/doc/refman/8.4/en/privileges-provided.html
//! MariaDB monitoring privilege: https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/show/show-replica-status

use crate::mysql::Provider;
use culprit_core::telemetry::*;
use culprit_model::{
    MeasurementScope,
    error::{ErrorCode, Result},
};
use culprit_model::{
    error_detail::CollectionStop, replication::NativeReplicationSample, runtime_measurement::MeasurementValue,
    time::SourceContinuity,
};
use culprit_mysql_knowledge::{reads::Flavor, replication_trends::CHANNEL_SOURCE};
use culprit_mysql_provider::native_test_support as support;
use culprit_protocol::{CollectionBudget, CollectionStatus, SourcePartition};
use fixture::{Fixture, Login, budget};
pub(super) use fixture::{required, valid_owner};

pub(super) mod capture;
mod fixture;
mod streaming;

#[test]
fn empirical_replication_conformance_does_not_promote_the_recipe_cost_qualification() {
    let recipe = crate::mysql::recipe_catalog()
        .into_iter()
        .find(|recipe| {
            recipe.selector == RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Replication))
        })
        .expect("native SHOW recipe");
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
}

#[tokio::test]
#[ignore = "requires nonce-owned MySQL/MariaDB channels and minimal monitor; run through the smoke supervisor"]
async fn minimal_monitor_captures_multiple_real_channels_with_native_clocks_and_strict_receipts() {
    let fixture = Fixture::open().await;
    let captured = capture::collect(&fixture, Login::Monitor, budget()).await;
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    let source = captured.manifest.description.as_ref().unwrap();
    let acquired = source.observation.snapshot_acquisition_context();
    assert_eq!(source.continuity, SourceContinuity::Unverified);
    let frame = source.observation.snapshot().unwrap();
    assert_eq!(frame.dataset, SnapshotDataset::Replication);
    assert_eq!(frame.records, 2);
    assert_eq!(frame.sources.len(), 1);
    assert_eq!(frame.sources[0].records, 2);
    assert_eq!(frame.sources[0].state, culprit_model::coverage::SourceState::Collected);
    let samples = capture::samples(&captured.records);
    assert_native_channels(&fixture, &samples);
    let show = capture::show_work(
        captured.manifest.read_metrics.as_ref().unwrap(),
        fixture.native.flavor,
        &fixture.native.version,
    );
    assert_eq!(show.failures, 0);
    assert_eq!(show.rows_decoded, culprit_model::Counter::new(2));
    let points = captured
        .records
        .iter()
        .map(|row| match &row.record {
            TelemetryRecord::Replication(point) => point.clone(),
            _ => panic!("original native replication point"),
        })
        .collect();
    let replay =
        required(ReplicationSnapshot::from_source(source, points), "captured native replication reconstruction");
    assert!(replay.is_valid());
    assert_eq!(replay.sources, frame.sources, "reconstruction preserves original native coverage");
    let context = replay.context.native().expect("context derives only from the captured source");
    assert_eq!(context.target, source.target);
    assert_eq!(context.partition, source.partition);
    assert!(context.partition.is_qualified(), "logical Target qualifies its declared source namespace");
    assert_eq!(context.has_qualified_local_owner(), acquired.is_some());
    if let Some(owner) = acquired {
        assert_eq!(context.partition, owner.partition);
    } else {
        assert_eq!(context.partition, SourcePartition::Target);
    }
    assert_eq!(source.continuity, SourceContinuity::Unverified);
    assert_eq!(context.database_writable, None, "snapshot replay cannot add an unrecorded role");
    eprintln!(
        "replication SHOW conformance: flavor={:?} version={} performance_schema={} native_rows=2 source_queries={}; client metrics are not native CPU/I/O or production cost qualification",
        fixture.native.flavor,
        fixture.native.version,
        fixture.native.performance_schema,
        captured.manifest.source_queries
    );
}

#[tokio::test]
#[ignore = "requires nonce-owned MySQL/MariaDB channels and minimal monitor; run through the smoke supervisor"]
async fn the_scan_buffered_show_uses_the_same_real_fields_without_process_or_instrumentation_privileges() {
    let fixture = Fixture::open().await;
    let observed = required(
        support::witnessed_show(&fixture.specification(Login::Monitor), &budget(), &fixture.native, true).await,
        "same-reader native replication witness",
    );
    let rows = required(observed.rows, "buffered native replication SHOW");
    let raw = observed.native;
    let rows = rows.into_iter().map(crate::mysql::captures::channel_observation).collect::<Result<Vec<_>>>().unwrap();
    let samples = rows
        .iter()
        .map(|point| {
            assert_eq!(point.source, CHANNEL_SOURCE);
            let ReplicationFact::Native(sample) = &point.fact else { panic!("native SHOW channel") };
            sample.as_ref()
        })
        .collect::<Vec<_>>();
    assert_native_channels(&fixture, &samples);
    assert_eq!(raw.len(), samples.len());
    for (original, sample) in raw.iter().zip(&samples) {
        for (native, key) in original.counters.iter().zip(["lag-seconds", "remaining-delay", "configured-delay"]) {
            assert_eq!(counter(sample, key), *native, "native NULL and zero remain different");
        }
        for (clock, key) in
            original.error_clocks.iter().zip(["io_error_at_without_offset", "sql_error_at_without_offset"])
        {
            assert_eq!(
                clock.present,
                fixture.native.flavor == Flavor::Mysql,
                "verify the actual native error-clock columns, not a guessed timestamp from another source"
            );
            assert_eq!(
                sample.measurements.properties.get(key).map(String::as_str),
                clock.value.as_deref().filter(|value| !value.is_empty()),
                "native error clocks stay exact; unsupported, NULL and empty clocks remain unavailable"
            );
        }
    }
    let metrics: ReadWorkMetrics = observed.metrics.unwrap().into();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(capture::show_work(&metrics, fixture.native.flavor, &fixture.native.version).failures, 0);
}

#[tokio::test]
#[ignore = "requires nonce-owned MySQL/MariaDB monitor and denied accounts; run through the smoke supervisor"]
async fn denied_native_show_preserves_the_terminal_failure_without_alias_retry_or_healthy_empty() {
    let fixture = Fixture::open().await;
    let captured = capture::denied(&fixture).await;
    assert_eq!(captured.manifest.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
    assert!(captured.records.is_empty());
    let show = capture::show_work(
        captured.manifest.read_metrics.as_ref().unwrap(),
        fixture.native.flavor,
        &fixture.native.version,
    );
    assert_eq!(show.failures, 1);
    assert_eq!(show.rows_decoded, culprit_model::Counter::new(0));
    assert!(captured.manifest.files.iter().all(|file| file.rows == 0 && file.status != CollectionStatus::Complete));
    let observed = required(
        support::witnessed_show(&fixture.specification(Login::Denied), &budget(), &fixture.native, false).await,
        "denied native replication witness",
    );
    let error = match observed.rows {
        Ok(_) => panic!("denied SHOW must never become a successful empty population"),
        Err(error) => error,
    };
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(
        capture::show_work(&observed.metrics.unwrap().into(), fixture.native.flavor, &fixture.native.version).failures,
        1
    );
}

fn assert_native_channels(fixture: &Fixture, samples: &[&NativeReplicationSample]) {
    assert_eq!(samples.len(), 2);
    let mut channels =
        samples.iter().map(|sample| sample.measurements.properties["channel"].clone()).collect::<Vec<_>>();
    channels.sort();
    let mut expected = fixture.channels.clone();
    expected.sort();
    assert_eq!(channels, expected);
    let mut errors = 0;
    let mut no_errors = 0;
    for sample in samples {
        let set = &sample.measurements;
        assert_eq!(set.scope, MeasurementScope::Server);
        assert!(sample.session.is_none() && sample.unresolved_session_id.is_none());
        assert_eq!(set.properties.get("source_host").map(String::as_str), Some("127.0.0.1"));
        assert!(set.counters.iter().all(|counter| counter.scope == MeasurementScope::Server
            && counter.reset == culprit_model::time::ResetMarker::Unknown));
        assert_eq!(counter(sample, "configured-delay"), Some(0));
        let read = set
            .counters
            .iter()
            .find(|counter| counter.key == "received-source-log-position")
            .expect("native read position");
        let current_mysql = fixture.native.flavor == Flavor::Mysql
            && culprit_model::version_at_least(&fixture.native.version, [8, 0, 22]);
        assert_eq!(read.native_name, if current_mysql { "read_source_log_pos" } else { "read_master_log_pos" });
        if counter(sample, "io-error-code") == Some(0) {
            no_errors += 1;
            assert!(!set.properties.contains_key("io_error_at_without_offset"));
        } else {
            errors += 1;
            assert!(
                counter(sample, "io-error-code")
                    .and_then(|value| u32::try_from(value).ok())
                    .is_some_and(|code| code > 0)
            );
            match fixture.native.flavor {
                Flavor::Mysql => {
                    let clock = set.properties.get("io_error_at_without_offset").expect("real native IO failure clock");
                    assert_eq!(clock.len(), 15);
                    assert!(!clock.ends_with('Z') && !clock.contains('+'));
                }
                Flavor::Mariadb => {
                    // MariaDB11.8 SHOW declares numeric errors but no Last_IO/SQL_Error_Timestamp.
                    // Its Master/Slave_last_event_time fields are event clocks, not error timestamps.
                    // https://github.com/MariaDB/server/blob/11.8/sql/sql_show.cc (slave_status_fields_info)
                    assert!(!set.properties.contains_key("io_error_at_without_offset"));
                    assert!(!set.properties.contains_key("sql_error_at_without_offset"));
                }
            }
        }
        for private in [
            "source_user",
            "master_user",
            "source_password",
            "master_password",
            "last_io_error",
            "last_sql_error",
            "retrieved_gtid_set",
            "executed_gtid_set",
        ] {
            assert!(!set.properties.contains_key(private), "native private transcript is outside the source allowlist");
        }
    }
    assert_eq!((no_errors, errors), (1, 1), "supervisor supplied one stopped and one real IO-error channel");
}

pub(super) fn counter(sample: &NativeReplicationSample, key: &str) -> Option<u64> {
    sample.measurements.counters.iter().find(|counter| counter.key == key).map(|counter| match &counter.value {
        MeasurementValue::Integer(value) => value.get(),
        MeasurementValue::Real(_) => panic!("SHOW native integers must remain exact integers"),
    })
}

/// The read asks the same questions whatever its budget, so one that has room for all of them names the server, and one
/// that lacks a single query says that it stopped instead of returning channels of a server that nobody names.
#[tokio::test]
#[ignore = "requires the smoke supervisor's disposable two-channel replica"]
async fn incident_owner_cost_on_a_minimal_monitor() {
    // The closing identity check reuses the grants from this connection, so these cover the uptime check too.
    const QUERIES: u32 = 15;
    let fixture = Fixture::open().await;
    for round in 0..6 {
        let cap = CollectionBudget { max_queries: QUERIES, ..budget() };
        let capture = capture::collect(&fixture, Login::Monitor, cap).await;
        assert_eq!(capture.manifest.status, CollectionStatus::Complete);
        let source = capture.manifest.description.as_ref().unwrap();
        assert!(source.observation.snapshot_acquisition_context().is_some(), "round {round} names no server");
        assert_eq!(capture.manifest.source_queries, QUERIES);
        assert_eq!(source.observation.snapshot().unwrap().records, 2);
        let metrics = &capture.manifest.read_metrics.as_ref().unwrap().templates;
        let elapsed = metrics.iter().map(|m| m.client_elapsed_ms).sum::<f64>();
        let charged = metrics.iter().map(|m| m.charged_value_bytes.get()).sum::<u64>();
        let rows = metrics.iter().map(|m| m.rows_decoded.get()).sum::<u64>();
        eprintln!(
            "channel-owner-cost product={:?} queries={} rows={rows} charged_bytes={charged} client_ms={elapsed:.3}",
            fixture.native.flavor, capture.manifest.source_queries
        );
    }
    let cap = CollectionBudget { max_queries: QUERIES - 1, ..budget() };
    let stopped = capture::collect(&fixture, Login::Monitor, cap).await.manifest;
    assert_eq!(stopped.status, CollectionStatus::Incomplete(CollectionStop::QueryLimit));
    let named = stopped.description.and_then(|source| source.observation.snapshot_acquisition_context().cloned());
    assert_eq!(named, None);
}
