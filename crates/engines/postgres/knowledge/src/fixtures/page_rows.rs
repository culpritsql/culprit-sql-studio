//! What a server answers to the statement of each page. The columns and the fields are those that the statements ask for.
//! https://www.postgresql.org/docs/18/monitoring-stats.html
use super::{
    replication_rows::{native_row, sender, slot},
    scripted::{AT, BACKEND, REQUEST},
};
use crate::{
    family::{
        catalog::DefinitionKind,
        scripted::{Answers, row},
    },
    memory,
    operational::{STATEMENTS_INFO_SOURCE, Selection, sources_of_any_version},
    paged_capture::PageRead,
    retention::{RetentionCoverage, read},
    statements::shipped_catalog,
};
use culprit_protocol::{declared_reads::test_support::CUSTOMER_VALUE, text_query::Row};
use serde_json::{Value, json};

const RESET: &str = "2026-11-14T01:00:00Z";

/// The rows of this page on a server of this version and role.
pub fn answers(page: PageRead, version: u32, standby: bool) -> Answers {
    let to = |parts: &[&str], rows: Vec<Row>| Answers::default().to(parts.iter().copied(), rows);
    match page {
        PageRead::Statements => to(&[r#""pg_stat_statements"(false) s"#], statements(version, None)),
        PageRead::Definitions => {
            let text = format!("SELECT * FROM orders WHERE note = '{CUSTOMER_VALUE}'");
            to(&[r#""pg_stat_statements"(true) s"#], statements(version, Some(&text)))
        }
        PageRead::Operational => operational(version, Selection::Database),
        PageRead::InstanceOperational => operational(version, Selection::Instance),
        PageRead::Settings => to(&["FROM pg_catalog.pg_settings WHERE name=ANY("], settings()),
        PageRead::Tables => to(&["AS size_basis"], vec![table(17_001, "orders"), table(17_002, "customers")]),
        PageRead::Indexes => to(&["AS index_oid"], vec![index(17_101, "orders_pkey"), index(17_102, "orders_note")]),
        PageRead::Replication => to(&[") native_replication "], replication(version, standby)),
        PageRead::Sequences => to(&["JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid"], sequences(version))
            .to(["pg_get_sequence_data("], values(version))
            .to(["pg_sequence_last_value("], values(version)),
        PageRead::Cleanup => to(&[") cleanup_holders "], holders(standby)),
        PageRead::Catalog(kind) => to(&[catalog_part(kind), ") native_catalog"], catalog(kind)),
    }
}

/// Two statements with the counters that this version has. Only a read of their texts asks for one.
fn statements(version: u32, text: Option<&str>) -> Vec<Row> {
    let columns = shipped_catalog(version).columns;
    let of = |query: &str| {
        let counters = columns.iter().map(|name| {
            let value = match name.as_str() {
                "userid" => "10",
                "dbid" => "16384",
                "queryid" => query,
                "toplevel" => "true",
                "min_exec_time" | "min_time" => "1",
                "mean_exec_time" | "mean_time" => "5",
                "max_exec_time" | "max_time" => "9",
                "stats_since" | "minmax_stats_since" => "2026-11-15T07:00:00Z",
                "query" => return (name.clone(), text.map(str::to_owned)),
                _ => "2",
            };
            (name.clone(), Some(value.to_owned()))
        });
        let own = [
            ("observed_at", Some(AT.to_owned())),
            ("all_reset", Some(RESET.to_owned())),
            ("removals", Some("0".to_owned())),
            ("source_text_bytes", text.map(|text| text.len().to_string())),
        ];
        Row::from_fields(counters.chain(own.map(|(name, value)| (name.to_owned(), value))))
    };
    ["-9223372036854775808", "6012345678901234567"].map(of).into()
}

/// A statement asks for these two only if the server has the one and the login may read the other.
const NOT_ALWAYS: [&str; 2] = [STATEMENTS_INFO_SOURCE, memory::SOURCE_NAME];

fn operational(version: u32, selection: Selection) -> Answers {
    let sources: Vec<_> = sources_of_any_version(selection).filter(|source| view_since(source) <= version).collect();
    let asks_for = |source: &str| format!("SELECT '{source}'::text");
    // The statement with the most of them comes first, because its text also has the parts of the others.
    [[true, true], [true, false], [false, true], [false, false]].into_iter().fold(Answers::default(), |answers, has| {
        let left_out = |source: &str| NOT_ALWAYS.iter().zip(has).any(|(one, has)| *one == source && !has);
        let asked = NOT_ALWAYS.iter().zip(has).filter(|(_, has)| *has).map(|(source, _)| asks_for(source));
        let rows =
            sources.iter().filter(|source| !left_out(source)).map(|source| native_row(source, "", counters(source)));
        answers.to([") native_health ".to_owned()].into_iter().chain(asked), rows)
    })
}

/// The first version whose statement asks for the view.
fn view_since(source: &str) -> u32 {
    match source {
        "pg_stat_wal" => 140_000,
        memory::SOURCE_NAME => memory::MIN_VERSION,
        "pg_stat_subscription_stats" => 150_000,
        "pg_stat_io" => 160_000,
        "pg_stat_checkpointer" => 170_000,
        _ => 0,
    }
}

fn counters(source: &str) -> Value {
    match source {
        "pg_stat_database" => json!({
            "datid": "16384", "datname": "shop", "numbackends": 14, "xact_commit": 91_204_331, "xact_rollback": 1_204,
            "blks_read": 310_224, "blks_hit": 812_004_551, "deadlocks": 0, "checksum_failures": 0,
            "checksum_last_failure": null, "session_time": 9_120_441_310.5, "sessions": 20_411, "sessions_abandoned": 3,
            "sessions_fatal": 0, "sessions_killed": 0, "stats_reset": RESET, "counter_observed_at": AT,
            "native_postmaster_started_at": "2026-11-14T00:00:00Z", "native_server_version_num": "180000",
            "native_block_bytes": "8192",
        }),
        "pg_database" => json!({"datname": "shop", "xid_age": 1_204_331, "mxid_age": 311}),
        "pg_stat_database_conflicts" => json!({
            "datid": "16384", "datname": "shop", "confl_lock": 1, "confl_deadlock": 0, "stats_reset": RESET,
            "counter_observed_at": AT, "in_recovery": false, "counter_member": member(),
        }),
        "pg_stat_subscription_stats" => json!({
            "subid": "16500", "subname": "orders_sub", "apply_error_count": 3, "sync_error_count": 0,
            "stats_reset": null, "counter_observed_at": AT, "in_recovery": false, "counter_member": member(),
        }),
        "pg_stat_archiver" => json!({
            "archived_count": 4_211, "last_archived_wal": "000000010000001700000042", "last_archived_time": AT,
            "failed_count": 0, "last_failed_wal": null, "last_failed_time": null, "stats_reset": RESET,
        }),
        "pg_stat_bgwriter" => json!({"buffers_clean": 88_120, "buffers_alloc": 9_310_204, "stats_reset": RESET}),
        "pg_stat_checkpointer" => json!({"num_timed": 8_630, "buffers_written": 5_120_774, "stats_reset": RESET}),
        "pg_stat_wal" => json!({"wal_records": 912_004_113, "wal_bytes": 98_412_004_113_u64, "stats_reset": RESET}),
        "pg_stat_io" => json!({
            "backend_type": "client backend", "object": "relation", "context": "normal", "reads": 310_224,
            "read_time": 0.0, "stats_reset": RESET,
        }),
        STATEMENTS_INFO_SOURCE => json!({"dealloc": 0, "stats_reset": RESET}),
        memory::SOURCE_NAME => json!({
            "name": "Buffer Blocks", "off": "8421504", "size": "134217728", "allocated_size": "134217728",
        }),
        other => panic!("nobody knows what {other} answers"),
    }
}

fn member() -> Value {
    json!({"address": "127.0.0.1", "port": "5432", "system_identifier": "42"})
}

fn settings() -> Vec<Row> {
    let setting = |(name, value, unit)| {
        row(&[
            ("name", Some(name)),
            ("setting", Some(value)),
            ("unit", unit),
            ("boot_value", Some(value)),
            ("reset_value", Some(value)),
            ("source", Some("default")),
            ("reset_source", None),
            ("context", Some("user")),
            ("pending_restart", Some("f")),
        ])
    };
    [("work_mem", "4096", Some("kB")), ("jit", "on", None)].map(setting).into()
}

fn table(oid: u32, name: &str) -> Row {
    let oid = oid.to_string();
    let stats = json!({
        "seq_scan": 12, "seq_tup_read": 48_000, "idx_scan": 310_224, "n_tup_ins": 20_411, "n_live_tup": 4_000,
        "n_dead_tup": 311, "vacuum_count": 0,
    });
    row(&[
        ("relation_id", Some(&oid)),
        ("schema_name", Some("public")),
        ("table_name", Some(name)),
        ("relation_kind", Some("r")),
        ("rows", Some("4000")),
        ("total_bytes", Some("81920")),
        ("has_pk", Some("t")),
        ("xid_age", Some("1204331")),
        ("size_basis", Some("catalog-estimate")),
        ("native_stats", Some(&stats.to_string())),
        ("all_rows", Some("2")),
    ])
}

fn index(oid: u32, name: &str) -> Row {
    let oid = oid.to_string();
    row(&[
        ("index_oid", Some(&oid)),
        ("table_oid", Some("17001")),
        ("schema_name", Some("public")),
        ("table_name", Some("orders")),
        ("index_name", Some(name)),
        ("kind", Some("btree")),
        ("indisunique", Some("t")),
        ("indisready", Some("t")),
        ("native_valid", Some("t")),
        ("native_keys", Some("1")),
        ("native_key_count", Some("1")),
        ("has_predicate", Some("f")),
        ("idx_scan", Some("310224")),
        ("estimated_bytes", Some("8192")),
        ("counted_since", Some(RESET)),
        ("all_rows", Some("2")),
    ])
}

const SEQUENCES: [(&str, &str); 2] = [("17301", "public.orders_id_seq"), ("17302", "public.customers_id_seq")];

fn sequences(version: u32) -> Vec<Row> {
    let sequence = |(oid, name)| {
        row(&[
            ("sequence_oid", Some(oid)),
            ("database_oid", Some("16384")),
            ("name", Some(name)),
            ("step", Some("1")),
            ("min_value", Some("1")),
            ("max_value", Some("2147483647")),
            ("cycle", Some("f")),
            ("all_rows", Some("2")),
            ("free_places", (version < 180_000).then_some("6400")),
            ("shows_locks", Some("true")),
        ])
    };
    SEQUENCES.map(sequence).into()
}

fn values(version: u32) -> Vec<Row> {
    let free = (version < 180_000).then_some("6400");
    let value = |(oid, _)| row(&[("sequence_oid", Some(oid)), ("current_value", Some("7")), ("free_places", free)]);
    SEQUENCES.map(value).into()
}

fn replication(version: u32, standby: bool) -> Vec<Row> {
    let on_this_server = |mut values: Value| {
        let own = json!({
            "server_version_num": version.to_string(), "read_database_oid": "16384", "read_standby": standby,
            "observed_at": AT, "full_visibility": true,
        });
        values.as_object_mut().unwrap().extend(own.as_object().unwrap().clone());
        values
    };
    let first = if standby {
        let recovery = json!({
            "kind": "standby", "name": "this server", "receive_lsn": "0/2000", "replay_lsn": "0/1000", "behind": "4096",
            "receiver": "streaming", "streaming_configured": true, "delay_s": "0",
        });
        native_row("pg_recovery", "local", on_this_server(recovery))
    } else {
        native_row("pg_stat_replication", "42", on_this_server(sender()))
    };
    vec![first, native_row("pg_replication_slots", "consumer", on_this_server(slot()))]
}

/// What the read covers, a session with an open transaction, and a slot that nobody reads from.
fn holders(standby: bool) -> Vec<Row> {
    let session = json!({
        "native_id": "4711", "name": "4711", "observed_at": AT, "backend_start": BACKEND, "transaction_start": REQUEST,
        "query_start": REQUEST, "database_oid": "16384", "database": "shop", "native_scope": "database",
        "data_xmin": "88112", "data_xmin_age": "20114", "seconds": "3600.000000", "program": "nightly-report",
        "username": "report", "host": "10.0.0.9", "state": "idle in transaction",
    });
    let slot = json!({
        "native_id": "orders_feed", "name": "orders_feed", "observed_at": AT, "native_scope": "server",
        "catalog_xmin": "88100", "catalog_xmin_age": "20126", "active": false, "database": "shop",
    });
    vec![
        native_row(RetentionCoverage::SOURCE, "", serde_json::to_value(read::coverage(standby)).unwrap()),
        native_row(read::Kind::Session.source(), "", session),
        native_row(read::Kind::Slot.source(), "", slot),
    ]
}

/// What only the statement of this kind has.
fn catalog_part(kind: DefinitionKind) -> &'static str {
    match kind {
        DefinitionKind::Columns => "a.attidentity",
        DefinitionKind::ForeignKeys => "WHERE c.contype='f'",
        DefinitionKind::Checks | DefinitionKind::UnvalidatedChecks => "WHERE k.contype='c'",
        DefinitionKind::UnvalidatedConstraints => "WHERE k.contype IN ('c','f')",
        DefinitionKind::Objects => "false AS has_definition",
        DefinitionKind::Partitions => "c.relpartbound IS NOT NULL",
        DefinitionKind::Triggers => "FROM pg_catalog.pg_trigger t",
        DefinitionKind::Statistics => "FROM pg_catalog.pg_stats s",
    }
}

fn catalog(kind: DefinitionKind) -> Vec<Row> {
    let of_orders = |own: Value| {
        let mut values = json!({"schema_name": "public", "table_name": "orders", "relation_oid": "17001"});
        values.as_object_mut().unwrap().extend(own.as_object().unwrap().clone());
        values
    };
    let (ids, values, has_definition) = match kind {
        DefinitionKind::Columns => (
            ["17001:1", "17001:2"],
            of_orders(json!({
                "column_name": "note", "ordinal": "1", "type_oid": "25", "type_modifier": "-1", "data_type": "text",
                "nullable": true, "identity": "", "generated": "", "collation_oid": "100", "statistics_target": "-1",
                "definition_md5": "7e716d0e702df0505fc72e2b89467910",
            })),
            true,
        ),
        DefinitionKind::ForeignKeys => (
            ["17233", "17234"],
            of_orders(json!({
                "name": "orders_customer_fkey", "ref_schema": "public", "ref_table": "customers",
                "ref_relation_oid": "17002", "column_numbers": "{2}", "ref_column_numbers": "{1}", "delete_rule": "a",
                "update_rule": "a", "match_type": "s", "validated": true, "deferrable": false, "deferred": false,
                "columns": ["customer_id"], "ref_columns": ["id"],
            })),
            false,
        ),
        DefinitionKind::Checks | DefinitionKind::UnvalidatedChecks | DefinitionKind::UnvalidatedConstraints => (
            ["17240", "17241"],
            of_orders(json!({
                "name": "orders_total_check", "constraint_type": "c", "validated": false, "no_inherit": false,
                "inheritance_count": "0", "inheritance_child": false, "column_numbers": "{3}",
                "definition_md5": "7e716d0e702df0505fc72e2b89467911",
            })),
            true,
        ),
        DefinitionKind::Objects | DefinitionKind::Partitions => (
            ["17001", "17002"],
            json!({
                "name": "orders", "schema_name": "public", "kind": "r", "owner_oid": "10", "persistence": "p",
                "access_method_oid": "2", "replica_identity": "d", "options": null, "partition_key": null,
                "partition_strategy": null, "parents": "{17000}",
            }),
            kind == DefinitionKind::Partitions,
        ),
        DefinitionKind::Triggers => (
            ["17250", "17251"],
            of_orders(json!({
                "name": "orders_audit", "function_oid": "17260", "enabled": "O", "internal": false, "type": "21",
                "deferrable": false, "deferred": false, "columns": "", "condition_md5": null,
            })),
            false,
        ),
        DefinitionKind::Statistics => (
            ["17001:1:false", "17001:2:false"],
            of_orders(json!({
                "column_name": "note", "inherited": false, "null_frac": "0.25", "average_width": "32",
                "distinct_values": "-0.5", "correlation": "0.1",
            })),
            false,
        ),
    };
    let values = values.to_string();
    let row = |id| {
        row(&[
            ("native_id", Some(id)),
            ("native_values", Some(&values)),
            ("definition", None),
            ("has_definition", Some(if has_definition { "t" } else { "f" })),
        ])
    };
    ids.map(row).into()
}
