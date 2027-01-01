use super::{Flavor, Rec, channel, query, read};
use crate::incidents::{MysqlPurgedGtids, channel_extent_from_sample, channel_running_from_sample};
use crate::reads::session::Value;
use crate::reads::testing::Read;
use crate::replication_trends::CHANNEL_SOURCE;
use culprit_model::{
    measurement::{CounterUnit, MeasurementScope},
    native_counters::{CounterNature, MeasurementValue, NativeCounterSample, NativeCounterSet},
    replication::NativeReplicationSample,
};
use culprit_protocol::CollectionStop;

fn mysql(channel: &str) -> Rec {
    Rec::from_values(vec![
        ("Channel_Name", channel.into()),
        ("Source_Host", "source.example.invalid".into()),
        ("Replica_IO_Running", "Connecting".into()),
        ("Replica_SQL_Running", "Yes".into()),
        ("Seconds_Behind_Source", Value::Null),
        ("SQL_Delay", Value::UInt(0)),
        ("Relay_Log_Space", Value::UInt(42)),
        ("Last_IO_Errno", Value::UInt(1045)),
        ("Last_SQL_Errno", Value::UInt(0)),
    ])
}

fn maria(channel: &str) -> Rec {
    Rec::from_values(vec![
        ("Connection_name", channel.into()),
        ("Master_Host", "primary.example.invalid".into()),
        ("Slave_IO_Running", "Yes".into()),
        ("Slave_SQL_Running", "No".into()),
        ("Seconds_Behind_Master", Value::UInt(7)),
        ("SQL_Delay", Value::UInt(0)),
        ("Relay_Log_Space", Value::UInt(42)),
        ("Last_IO_Errno", Value::UInt(0)),
        ("Last_SQL_Errno", Value::UInt(1062)),
    ])
}

fn sample(row: &Rec) -> NativeCounterSet {
    let flavor = if row.has_column("connection_name") { Flavor::Mariadb } else { Flavor::Mysql };
    channel(row, flavor).unwrap()
}

fn counter<'a>(point: &'a NativeCounterSet, key: &str) -> &'a NativeCounterSample {
    point.counters.iter().find(|counter| counter.key == key).unwrap()
}

#[test]
fn renamed_status_commands_are_selected_from_the_native_product_version() {
    for (flavor, version, expected) in [
        (Flavor::Mysql, "5.7.44", "SHOW SLAVE STATUS"),
        (Flavor::Mysql, "8.0.21", "SHOW SLAVE STATUS"),
        (Flavor::Mysql, "8.0.22", "SHOW REPLICA STATUS"),
        (Flavor::Mysql, "8.4.11", "SHOW REPLICA STATUS"),
        (Flavor::Mariadb, "10.5.0-MariaDB", "SHOW ALL SLAVES STATUS"),
        (Flavor::Mariadb, "10.5.1-MariaDB", "SHOW ALL REPLICAS STATUS"),
        (Flavor::Mariadb, "5.5.5-10.11.9-MariaDB", "SHOW ALL REPLICAS STATUS"),
    ] {
        assert_eq!(query(flavor, version), expected, "{version}");
    }
}

#[test]
fn receiver_applier_positions_delay_skip_and_error_codes_remain_exact_native_points() {
    let point = sample(&mysql("").with_fields(&[
        ("source_log_file", "bin.000002".into()),
        ("read_source_log_pos", "9007199254740993".into()),
        ("relay_source_log_file", "bin.000001".into()),
        ("exec_source_log_pos", Value::UInt(u64::MAX)),
        ("relay_log_file", "relay.000004".into()),
        ("relay_log_pos", Value::UInt(4)),
        ("sql_remaining_delay", Value::UInt(0)),
        ("skip_counter", Value::UInt(0)),
        ("auto_position", Value::UInt(1)),
        ("last_io_error_timestamp", "261115 01:02:03".into()),
        ("last_sql_error_timestamp", "".into()),
    ]));
    assert!(point.is_valid());
    assert_eq!(point.scope, MeasurementScope::Server);
    assert_eq!(counter(&point, "received-source-log-position").value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(counter(&point, "executed-source-log-position").value, MeasurementValue::count(u64::MAX));
    assert_eq!(counter(&point, "remaining-delay").value.integer(), Some(0));
    assert_eq!(counter(&point, "skip-counter").value.integer(), Some(0));
    assert_eq!(counter(&point, "configured-delay").value.integer(), Some(0));
    assert_eq!(counter(&point, "io-error-code").value.integer(), Some(1045));
    assert_eq!(counter(&point, "sql-error-code").value.integer(), Some(0));
    assert!(point.counters.iter().all(|counter| counter.key != "lag-seconds"));
    assert_eq!(point.properties["channel"], "");
    assert_eq!(point.properties["io_error_at_without_offset"], "261115 01:02:03");
    assert!(!point.properties.contains_key("sql_error_at_without_offset"));
    assert_eq!(counter(&point, "received-source-log-position").native_name, "read_source_log_pos");
    assert_eq!(counter(&point, "received-source-log-position").unit, CounterUnit::Bytes);
}

#[test]
fn native_invalid_gtid_only_positions_are_not_repaired_or_subtracted_into_backlog() {
    let point = sample(&mysql("gtid").with_fields(&[
        ("source_log_file", "INVALID".into()),
        ("relay_source_log_file", "INVALID".into()),
        ("read_source_log_pos", Value::UInt(0)),
        ("exec_source_log_pos", Value::UInt(0)),
        ("auto_position", Value::UInt(1)),
    ]));
    assert_eq!(point.properties["source_log_file"], "INVALID");
    assert_eq!(counter(&point, "received-source-log-position").value.integer(), Some(0));
    assert_eq!(counter(&point, "executed-source-log-position").value.integer(), Some(0));
    assert!(point.counters.iter().all(|counter| !counter.key.contains("backlog")));
}

#[test]
fn maria_parallel_context_retains_totals_without_claiming_counter_reset_or_current_failure() {
    let point = sample(&maria("orders").with_fields(&[
        ("parallel_mode", "optimistic".into()),
        ("using_gtid", "Slave_Pos".into()),
        ("slave_sql_state", "Updating".into()),
        ("slave_sql_running_state", "Waiting for work from SQL thread".into()),
        ("slave_ddl_groups", Value::UInt(9_007_199_254_740_993)),
        ("slave_non_transactional_groups", Value::UInt(0)),
        ("slave_transactional_groups", Value::UInt(45)),
        ("retried_transactions", Value::UInt(2)),
        ("executed_log_entries", Value::UInt(51)),
        ("slave_received_heartbeats", Value::UInt(8)),
        ("master_last_event_time", "2026-11-15 08:00:00".into()),
        ("slave_last_event_time", "2026-11-15 07:59:58".into()),
    ]));
    assert_eq!(point.properties["parallel_mode"], "optimistic");
    assert_eq!(point.properties["sql_state"], "Updating");
    assert_eq!(point.properties["sql_running_state"], "Waiting for work from SQL thread");
    assert_eq!(point.properties["source_last_event_at_without_offset"], "2026-11-15 08:00:00");
    for key in [
        "ddl-groups",
        "non-transactional-groups",
        "transactional-groups",
        "retried-transactions",
        "executed-log-entries",
        "received-heartbeats",
    ] {
        let counter = counter(&point, key);
        assert_eq!(counter.nature, CounterNature::Cumulative);
        assert_eq!(counter.reset, culprit_model::ResetMarker::Unknown);
    }
    assert_eq!(counter(&point, "ddl-groups").value.integer(), Some(9_007_199_254_740_993));
    assert_eq!(counter(&point, "non-transactional-groups").value.integer(), Some(0));
}

#[test]
fn native_column_absence_null_and_zero_never_become_each_other() {
    let omitted = sample(&mysql("a"));
    let null = sample(&mysql("a").with_fields(&[("sql_remaining_delay", Value::Null)]));
    let zero = sample(&mysql("a").with_fields(&[("sql_remaining_delay", Value::UInt(0))]));
    for point in [&omitted, &null] {
        assert!(point.counters.iter().all(|counter| counter.key != "remaining-delay"));
        assert!(!point.properties.contains_key("parallel_mode"));
    }
    assert_eq!(counter(&zero, "remaining-delay").value.integer(), Some(0));
    for value in [Value::Int(-1), Value::Double(1.0), "1.5".into(), "18446744073709551616".into()] {
        assert!(channel(&mysql("a").with_fields(&[("read_source_log_pos", value)]), Flavor::Mysql).is_err());
    }
    assert!(channel(&mysql("a").with_fields(&[("channel_name", Value::Null)]), Flavor::Mysql).is_err());
    assert!(
        channel(&mysql("a").with_fields(&[("last_io_error_timestamp", "private query text".into())]), Flavor::Mysql)
            .is_err()
    );
}

#[test]
fn bounded_filter_context_is_exact_or_explicitly_withheld_and_secrets_never_enter_the_fact() {
    let point = sample(&mysql("private_channel").with_fields(&[
        ("replicate_do_db", "orders,archive".into()),
        ("replicate_ignore_db", "".into()),
        ("replicate_rewrite_db", "(source_db,local_db)".into()),
        ("replicate_wild_do_table", "x".repeat(2_049).into()),
        ("source_user", "PRIVATE_LOGIN_CANARY".into()),
        ("source_password", "PRIVATE_PASSWORD_CANARY".into()),
        ("source_ssl_key", "PRIVATE_KEY_PATH_CANARY".into()),
        ("last_io_error", "PRIVATE_ERROR_SQL_CANARY".into()),
        ("last_sql_error", Value::Bytes(vec![0xff; 8])),
        ("retrieved_gtid_set", "PRIVATE_RETRIEVED_GTID_CANARY".repeat(4_096).into()),
        ("executed_gtid_set", "PRIVATE_EXECUTED_GTID_CANARY".repeat(4_096).into()),
    ]));
    assert_eq!(point.properties["replicate_do_db"], "orders,archive");
    assert_eq!(point.properties["replicate_ignore_db"], "");
    assert_eq!(point.properties["withheld_fields"], "replicate_wild_do_table");
    assert!(!point.properties.contains_key("replicate_wild_do_table"));
    // Logins are shown, also when the source refuses this one. Nothing else of how it logs in is.
    assert_eq!(point.properties["source_user"], "PRIVATE_LOGIN_CANARY");
    let json = serde_json::to_string(&point).unwrap();
    for private in [
        "PRIVATE_PASSWORD_CANARY",
        "PRIVATE_KEY_PATH_CANARY",
        "PRIVATE_ERROR_SQL_CANARY",
        "PRIVATE_RETRIEVED_GTID_CANARY",
        "PRIVATE_EXECUTED_GTID_CANARY",
    ] {
        assert!(!json.contains(private), "{private}");
    }
}

#[test]
fn both_native_products_use_one_bounded_show_for_every_channel_without_optional_followup() {
    crate::reads::testing::complete(async {
        for (flavor, version, rows, command) in [
            (Flavor::Mysql, "8.4.11", vec![mysql(""), mysql("orders")], "SHOW REPLICA STATUS"),
            (Flavor::Mariadb, "10.11.9-MariaDB", vec![maria(""), maria("orders")], "SHOW ALL REPLICAS STATUS"),
        ] {
            let mut reader = Read::with(vec![Ok(rows)]).with_query_budget(1, 0);
            let points = read(&mut reader, flavor, version).await.unwrap();
            assert_eq!(points.len(), 2);
            assert_ne!(points[0].key().unwrap(), points[1].key().unwrap());
            assert_eq!(reader.queries.len(), 1);
            assert_eq!(reader.queries[0], (command.into(), vec![], culprit_model::limits::MAX_RESULT_ROWS));
            assert!(reader.replies.is_empty());
            assert_eq!(reader.closed, 0, "the borrowed outer reader retains native lifecycle ownership");
        }
    });
}

#[test]
fn failure_empty_and_duplicate_channels_preserve_the_native_read_result_without_retry() {
    crate::reads::testing::complete(async {
        for stop in [
            CollectionStop::TimedOut,
            CollectionStop::Cancelled,
            CollectionStop::CancellationUnconfirmed,
            CollectionStop::RowLimit,
        ] {
            let mut reader = Read::with(vec![Err(stop.error())]);
            assert_eq!(
                read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap_err().detail,
                Some(culprit_model::ErrorDetail::CollectionStopped(stop))
            );
            assert_eq!(reader.queries.len(), 1);
        }
        let mut reader = Read::with(vec![Ok(vec![])]);
        assert!(read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap().is_empty());
        let mut reader = Read::with(vec![Ok(vec![mysql("same"), mysql("same")])]);
        assert!(read(&mut reader, Flavor::Mysql, "8.4.11").await.is_err());
        assert_eq!(reader.queries.len(), 1);
    });
}

#[test]
fn only_the_list_of_the_channels_says_that_a_receiver_tries_again() {
    let refused = NativeReplicationSample::new(channel(&mysql("orders"), Flavor::Mysql).unwrap()).unwrap();
    assert!(channel_extent_from_sample(CHANNEL_SOURCE, &refused).is_some_and(|seen| seen.is_tried_again));
    assert!(channel_extent_from_sample("another-list", &refused).is_none());
}

/// Another list can have rows that look like a channel. None of them ends the incident about one.
#[test]
fn only_the_list_of_the_channels_says_that_a_channel_runs_again() {
    let read = |row: Rec| NativeReplicationSample::new(channel(&row, Flavor::Mysql).unwrap()).unwrap();
    let running = read(mysql("orders").with_fields(&[("replica_io_running", "Yes".into())]));
    assert!(channel_running_from_sample(CHANNEL_SOURCE, &running));
    assert!(!channel_running_from_sample("another-list", &running));
    assert!(!channel_running_from_sample(CHANNEL_SOURCE, &read(mysql("orders"))), "its receiver is refused");
}

/// A shared copy says everything that a channel reported, so it explains the same failure.
#[test]
fn a_shared_channel_keeps_every_property_that_can_be_read() {
    use crate::replication::{CLOCKS, FILTER_FIELDS, OPTIONAL_PROPERTIES, REQUIRED_PROPERTIES, known_property};
    let mut columns = Vec::new();
    for (name, native) in REQUIRED_PROPERTIES.iter().chain(OPTIONAL_PROPERTIES) {
        columns.push((native[0], Value::from(if *name == "io_running" { "No" } else { "a word of a later version" })));
    }
    for &(_, native, compact) in CLOCKS {
        columns.push((native, if compact { "261115 01:02:03" } else { "2026-11-15 01:02:03" }.into()));
    }
    let (long, filters) = FILTER_FIELDS.split_first().unwrap();
    columns.extend(filters.iter().map(|&native| (native, Value::from("shop.orders"))));
    columns.push((long, Value::from("shop,".repeat(500))));
    columns.extend([
        ("auto_position", Value::UInt(1)),
        ("last_io_errno", Value::UInt(13114)),
        (
            "last_io_error",
            "Got fatal error 1236 from source when reading data from binary log: 'Cannot replicate because the source \
             purged required binary logs. Replicate the missing transactions from elsewhere,"
                .into(),
        ),
    ]);
    let original = NativeReplicationSample::new(channel(&Rec::from_values(columns), Flavor::Mysql).unwrap()).unwrap();
    let mut shared = original.clone();
    culprit_model::redact::redact_native_replication_sample(&mut shared, known_property).unwrap();
    assert_eq!(shared, original);
    let properties = &shared.measurements.properties;
    let named = REQUIRED_PROPERTIES.len() + OPTIONAL_PROPERTIES.len() + CLOCKS.len() + filters.len();
    assert_eq!(properties.len(), named + 2, "with the filter that is too long and the reason of the refusal");
    assert!(properties.keys().all(|name| known_property(name)));
    assert!(MysqlPurgedGtids::from_replication_sample(CHANNEL_SOURCE, &shared).is_some());
}

#[test]
fn a_binlog_refusal_identifies_missing_gtids_only_on_the_stopped_auto_positioned_mysql_receiver() {
    let current = "Cannot replicate because the source purged required binary logs. Replicate the missing transactions from elsewhere, or provision a new replica from backup.";
    let legacy = "The slave is connecting using CHANGE MASTER TO MASTER_AUTO_POSITION = 1, but the master has purged binary logs containing GTIDs that the slave requires. Replicate the missing transactions from elsewhere,";
    for (flavor, state, auto, code, wrapper, detail, confirmed) in [
        (Flavor::Mysql, "No", 1, 13114, "source", current, true),
        (Flavor::Mysql, "No", 1, 1236, "master", legacy, true),
        (Flavor::Mysql, "No", 1, 13114, "source", legacy, true),
        (Flavor::Mysql, "Yes", 1, 13114, "source", current, false),
        (Flavor::Mysql, "No", 0, 13114, "source", current, false),
        (Flavor::Mariadb, "No", 1, 13114, "source", current, false),
        (Flavor::Mysql, "No", 1, 1045, "source", current, false),
        (Flavor::Mysql, "No", 1, 13114, "unrecognized", current, false),
        (Flavor::Mysql, "No", 1, 13114, "source", "could not find first log file", false),
    ] {
        let message = format!(
            "Got fatal error 1236 from {wrapper} when reading data from binary log: '{detail} PRIVATE_GTID_CANARY'"
        );
        let original = channel(
            &mysql("orders").with_fields(&[
                ("replica_io_running", state.into()),
                ("auto_position", Value::UInt(auto)),
                ("last_io_errno", Value::UInt(code)),
                ("last_io_error", message.into()),
            ]),
            flavor,
        )
        .unwrap();
        assert_eq!(MysqlPurgedGtids::from_channel(&original).is_some(), confirmed);
        let archived = serde_json::to_string(&original).unwrap();
        assert!(!archived.contains("PRIVATE_GTID_CANARY"));
        assert!(!archived.contains("Got fatal error"));
    }
}
