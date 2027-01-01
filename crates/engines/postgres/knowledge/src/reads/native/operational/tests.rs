use super::super::metadata::{Metadata, StatementCatalog};
use super::*;
use culprit_model::{MeasurementScope, ResetMarker, time::canonical_time};
use culprit_protocol::CollectionStop;
use culprit_protocol::text_query::Row;
use std::collections::BTreeMap;

fn metadata(version: u32, extension_info: bool) -> Metadata {
    Metadata {
        database: culprit_model::DatabaseIdentity::server(
            culprit_postgres_portable::ID,
            "fixture",
            "fixture.invalid",
            5432,
            None,
        ),
        database_oid: 42,
        version,
        started_at: "2020-01-01T05:00:00Z".into(),
        at: "2020-01-01T06:00:00Z".into(),
        block_bytes: 8192,
        full_visibility: true,
        counter_member_access: true,
        standby: false,
        replay_pause_access: super::super::replication::ReplayPauseAccess { requested: false, state: false },
        statements: extension_info.then(|| StatementCatalog {
            schema: "diagnostic".into(),
            columns: Default::default(),
            info: true,
            extension_version: None,
            max_entries: None,
        }),
    }
}

#[test]
fn native_version_and_ownership_select_one_disjoint_source_set() {
    for version in [100_000, 130_000, 140_000, 150_000, 160_000, 170_000, 180_000, 190_000] {
        let meta = metadata(version, true);
        let database = selected_sources(&meta, Selection::Database);
        let instance = selected_sources(&meta, Selection::Instance);
        assert!(!database.is_empty() && !instance.is_empty());
        assert!(database.iter().all(|source| !instance.contains(source)));
        let all = sources(&meta);
        assert_eq!(database.len() + instance.len(), all.len());
        assert!(all.iter().all(|source| database.contains(source) || instance.contains(source)));
        assert!(database.contains(&"pg_stat_database") && database.contains(&"pg_database"));
        assert!(
            instance.contains(&"pg_stat_statements_info"),
            "the extension's reset/deallocation totals cover all databases"
        );
        assert_eq!(instance.contains(&"pg_stat_wal"), version >= 140_000);
        assert_eq!(database.contains(&"pg_stat_subscription_stats"), version >= 150_000);
        assert_eq!(instance.contains(&"pg_stat_io"), version >= 160_000);
        assert_eq!(instance.contains(&"pg_stat_checkpointer"), version >= 170_000);
        assert_eq!(instance.contains(&super::super::memory::SOURCE_NAME), version >= 130_000);
        let database_sql = selected_query(
            &meta,
            51,
            Selection::Database,
            crate::reads::native::memory::Access::Available,
            crate::reads::fixture_owner().spec(),
        )
        .unwrap();
        let instance_sql = selected_query(
            &meta,
            51,
            Selection::Instance,
            crate::reads::native::memory::Access::Available,
            crate::reads::fixture_owner().spec(),
        )
        .unwrap();
        assert!(database_sql.contains("WHERE s.datid=42") && database_sql.ends_with("LIMIT 51"));
        assert!(!database_sql.contains("pg_stat_bgwriter") && !database_sql.contains("pg_stat_statements_info"));
        assert!(!instance_sql.contains("WHERE s.datid=") && !instance_sql.contains("pg_stat_database"));
        assert!(instance_sql.contains("\"diagnostic\".\"pg_stat_statements_info\""));
    }
    assert!(!selected_sources(&metadata(180_000, false), Selection::Instance).contains(&"pg_stat_statements_info"));
}

#[test]
fn denied_shared_memory_remains_declared_but_does_not_remove_other_instance_sources() {
    let meta = metadata(180_000, true);
    let sources = selected_sources(&meta, Selection::Instance);
    assert!(sources.contains(&super::super::memory::SOURCE_NAME));
    let query = selected_query(
        &meta,
        51,
        Selection::Instance,
        super::super::memory::Access::Restricted,
        crate::reads::fixture_owner().spec(),
    )
    .unwrap();
    assert!(!query.contains("pg_shmem_allocations"));
    assert!(query.contains("\"pg_catalog\".\"pg_stat_bgwriter\"") && query.contains("\"pg_catalog\".\"pg_stat_wal\""));
    let memory = serde_json::json!({"name":"Buffer Blocks","off":"4096","size":"8192","allocated_size":"8192"});
    let row = Row::from_fields([
        ("native_source".into(), Some(super::super::memory::SOURCE_NAME.into())),
        ("native_values".into(), Some(memory.to_string())),
    ]);
    let (source, counters) = decode(&row, &meta, Selection::Instance).unwrap();
    assert_eq!(source, super::super::memory::SOURCE_NAME);
    let started_at = culprit_model::time::canonical_time(&meta.started_at).unwrap();
    let belongs_to =
        |selected| crate::operational::belongs_to(selected, &counters, &meta.database_oid_string(), &started_at);
    assert!(belongs_to(&source));
    assert!(!belongs_to(crate::operational::ARCHIVER_SOURCE));
    assert_eq!(counters.properties["name"], "Buffer Blocks");
    assert_eq!(counters.counters[0].value.integer(), Some(8192));
    assert!(decode(&row, &meta, Selection::Database).is_err());
}

fn row(source: &str, values: serde_json::Value) -> Row {
    Row::from_fields([
        ("native_source".into(), Some(source.into())),
        ("native_values".into(), Some(values.to_string())),
    ])
}

#[test]
fn native_decoding_enforces_requested_scope_before_admitting_counters() {
    let meta = metadata(180_000, true);
    let database = row(
        "pg_stat_database",
        serde_json::json!({"datname":"fixture","deadlocks":0,"stats_reset":"2020-01-01T05:30:00Z"}),
    );
    let instance = row(
        "pg_stat_archiver",
        serde_json::json!({"archived_count":42,"failed_count":null,"stats_reset":"2020-01-01T05:30:00Z"}),
    );
    assert!(decode(&database, &meta, Selection::Instance).is_err());
    assert!(decode(&instance, &meta, Selection::Database).is_err());
    let (_, counters) = decode(&database, &meta, Selection::Database).unwrap();
    assert_eq!(counters.scope, MeasurementScope::Database);
    assert_eq!(counters.identity.qualifiers.get("dbid").map(String::as_str), Some("42"));
    assert_eq!(counters.counters[0].value.integer(), Some(0));
    let (_, counters) = decode(&instance, &meta, Selection::Instance).unwrap();
    assert_eq!(counters.scope, MeasurementScope::Server);
    assert!(!counters.identity.qualifiers.contains_key("dbid"));
    assert_eq!(counters.counters.len(), 1, "NULL failed_count remains unknown, not a measured zero");
    assert_eq!(counters.counters[0].value.integer(), Some(42));
    assert!(counters.counters.iter().all(|counter| counter.scope == MeasurementScope::Server));
    let removed_source = row("pg_stat_checkpointer", serde_json::json!({"num_done":1}));
    assert!(decode(&removed_source, &metadata(160_000, false), Selection::Instance).is_err());
}

#[test]
fn native_subscription_oids_keep_distinct_counter_owners_and_refuse_missing_or_coerced_identity() {
    let meta = metadata(180_000, false);
    let values = |oid| {
        serde_json::json!({
            "subid":oid,"subname":"fixture subscription","apply_error_count":0,"sync_error_count":2,
            "stats_reset":"2020-01-01T05:30:00Z",
        })
    };
    let mut keys = std::collections::BTreeSet::new();
    for oid in ["73", "4294967295"] {
        let record =
            decode(&row("pg_stat_subscription_stats", values(serde_json::json!(oid))), &meta, Selection::Database)
                .unwrap();
        let (_, counters) = record;
        assert_eq!(counters.identity.qualifiers.get("subid").map(String::as_str), Some(oid));
        assert_eq!(counters.identity.qualifiers.get("dbid").map(String::as_str), Some("42"));
        assert!(
            keys.insert(counters.key().unwrap()),
            "different native subscriptions cannot collapse to one counter owner"
        );
    }
    for oid in [
        serde_json::json!(73),
        serde_json::json!(null),
        serde_json::json!(false),
        serde_json::json!("0"),
        serde_json::json!("073"),
        serde_json::json!("4294967296"),
    ] {
        assert_eq!(
            CollectionStop::from_error(
                &decode(&row("pg_stat_subscription_stats", values(oid.clone())), &meta, Selection::Database)
                    .unwrap_err()
            ),
            CollectionStop::InvalidPage,
            "{oid}"
        );
    }
    let mut missing = values(serde_json::json!("73"));
    missing.as_object_mut().unwrap().remove("subid");
    assert!(decode(&row("pg_stat_subscription_stats", missing), &meta, Selection::Database).is_err());
}

/// Release 19 has two numbers in place of the one that an incident and a report count with.
#[test]
fn the_failed_first_copies_are_one_number_on_every_release() {
    let sql = |version| {
        let (access, owner) = (super::super::memory::Access::Restricted, crate::reads::fixture_owner());
        selected_query(&metadata(version, false), 32, Selection::Database, access, owner.spec()).unwrap()
    };
    let sum = "pg_catalog.to_jsonb(s) || \
        pg_catalog.jsonb_build_object('sync_error_count',(s.sync_table_error_count+s.sync_seq_error_count)) || ";
    for (version, counts_apart) in [(150_000, false), (189_999, false), (190_000, true)] {
        assert_eq!(sql(version).contains(sum), counts_apart, "{version}");
        let of_a_scan = crate::scan_counters::subscription_query(version).unwrap();
        let expected = if counts_apart {
            "(st.sync_table_error_count+st.sync_seq_error_count)::float8 AS sync_errors"
        } else {
            "st.sync_error_count::float8 AS sync_errors"
        };
        assert!(of_a_scan.contains(expected), "{version}: {of_a_scan}");
    }
    let values = serde_json::json!({"subid":"73","subname":"orders","apply_error_count":0,"sync_error_count":3,
        "sync_table_error_count":2,"sync_seq_error_count":1,"stats_reset":"2026-01-01T00:00:00Z"});
    let (_, set) =
        decode(&row("pg_stat_subscription_stats", values), &metadata(190_000, false), Selection::Database).unwrap();
    let kept: Vec<_> = set.counters.iter().map(|counter| (counter.key.as_str(), counter.value.integer())).collect();
    assert_eq!(kept, [("apply_error_count", Some(0)), ("sync_error_count", Some(3))]);
}

#[test]
fn recovery_conflicts_use_the_database_reset_only_with_a_consistent_statistics_read() {
    let sql = |version| {
        selected_query(
            &metadata(version, false),
            32,
            Selection::Database,
            super::super::memory::Access::Restricted,
            crate::reads::fixture_owner().spec(),
        )
        .unwrap()
    };
    let legacy = sql(140_000);
    assert!(legacy.contains("pg_catalog.pg_stat_get_db_stat_reset_time(s.datid)"));
    assert!(!legacy.contains("stats_fetch_consistency"));
    let current = sql(180_000);
    assert!(current.contains("CASE WHEN pg_catalog.current_setting('stats_fetch_consistency') IN ('cache','snapshot') THEN pg_catalog.pg_stat_get_db_stat_reset_time(s.datid) END"));
    let meta = metadata(180_000, false);
    for (epoch, reset) in [
        (serde_json::Value::Null, ResetMarker::Unknown),
        (serde_json::json!("2020-01-01T05:10:00Z"), ResetMarker::At(canonical_time("2020-01-01T05:10:00Z").unwrap())),
    ] {
        let values = serde_json::json!({"datid":"42","datname":"fixture","confl_lock":4,"stats_reset":epoch,
            "in_recovery":true,"counter_observed_at":"2020-01-01T05:59:00Z"});
        let (_, set) = decode(&row("pg_stat_database_conflicts", values), &meta, Selection::Database).unwrap();
        assert_eq!(set.counters[0].reset, reset);
        assert_eq!(set.properties["in_recovery"], "true");
        assert_eq!(set.properties["counter_observed_at"], canonical_time("2020-01-01T05:59:00Z").unwrap());
    }
}

#[test]
fn subscription_conflict_reasons_remain_independent_of_total_apply_and_sync_errors() {
    let meta = metadata(180_000, false);
    let values = serde_json::json!({"subid":"73","subname":"orders","apply_error_count":2,"sync_error_count":0,
        "confl_insert_exists":2,"confl_update_missing":1,"confl_unknown_future":9,
        "stats_reset":"2020-01-01T05:10:00Z","in_recovery":false,"counter_observed_at":"2020-01-01T05:59:00Z"});
    let (_, set) = decode(&row("pg_stat_subscription_stats", values), &meta, Selection::Database).unwrap();
    assert_eq!(set.identity.qualifiers["subid"], "73");
    assert_eq!(set.properties["subname"], "orders");
    assert_eq!(set.properties["in_recovery"], "false");
    let totals: BTreeMap<_, _> =
        set.counters.iter().map(|counter| (counter.key.as_str(), counter.value.integer().unwrap())).collect();
    assert_eq!(
        totals,
        BTreeMap::from([
            ("apply_error_count", 2),
            ("sync_error_count", 0),
            ("confl_insert_exists", 2),
            ("confl_update_missing", 1)
        ])
    );
}

#[test]
fn inaccessible_control_metadata_is_omitted_from_the_statement_before_postgres_checks_function_grants() {
    let mut meta = metadata(180_000, false);
    meta.counter_member_access = false;
    let sql = selected_query(
        &meta,
        16,
        Selection::Database,
        super::super::memory::Access::Restricted,
        crate::reads::fixture_owner().spec(),
    )
    .unwrap();
    assert!(!sql.contains("pg_control_system"));
    assert!(sql.contains("SELECT NULL::jsonb AS member"));
    assert!(sql.contains("\"pg_catalog\".\"pg_stat_subscription_stats\""));
    assert!(sql.contains("\"pg_catalog\".\"pg_stat_database_conflicts\""));
}
