use crate::{
    native::metadata::{Metadata, StatementCatalog},
    rows::Row,
};
use culprit_model::DatabaseIdentity;
use std::collections::BTreeSet;
pub fn metadata(version: u32) -> Metadata {
    let mut columns: BTreeSet<String> = [
        "userid",
        "dbid",
        "queryid",
        "query",
        "calls",
        "rows",
        "total_exec_time",
        "mean_exec_time",
        "max_exec_time",
        "min_exec_time",
        "stddev_exec_time",
        "temp_blks_read",
        "temp_blks_written",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if version >= 140_000 {
        columns.insert("toplevel".into());
    }
    if version >= 150_000 {
        columns.extend([TEMP_READ_TIME.column.into(), TEMP_WRITE_TIME.column.into()]);
    }
    if version >= 170_000 {
        columns.extend(["stats_since".into(), "minmax_stats_since".into()]);
    }
    Metadata {
        database: DatabaseIdentity::server(culprit_postgres_portable::ID, "app", "localhost", 5432, None),
        database_oid: "16384".into(),
        version,
        started_at: "2020-01-01T00:00:00Z".into(),
        at: "2020-01-02T00:00:00Z".into(),
        block_bytes: 16384,
        full_visibility: true,
        counter_member_access: true,
        standby: false,
        replay_pause_access: culprit_postgres_knowledge::replication::ReplayPauseAccess {
            requested: false,
            state: false,
        },
        statements: Some(StatementCatalog {
            schema: "public".into(),
            columns,
            info: true,
            extension_version: Some("1.12".into()),
            max_entries: Some(5000),
        }),
    }
}

pub fn row() -> Row {
    row_with_stats_since("2020-01-01T12:00:00Z")
}
pub fn row_with_stats_since(since: &str) -> Row {
    fields(&[
        ("userid", Some("10")),
        ("dbid", Some("16384")),
        ("queryid", Some("-9223372036854775808")),
        ("toplevel", Some("true")),
        ("observed_at", Some("2020-01-02T00:00:00Z")),
        ("stats_since", Some(since)),
        ("minmax_stats_since", Some("2020-01-01T18:00:00Z")),
        ("calls", Some("2")),
        ("rows", Some("1")),
        ("total_exec_time", Some("10")),
        ("mean_exec_time", Some("5")),
        ("min_exec_time", Some("1")),
        ("max_exec_time", Some("9")),
        ("stddev_exec_time", Some("4")),
        ("temp_blks_read", Some("9007199254740993")),
        ("temp_blks_written", Some("9223372036854775807")),
        ("temp_blk_read_time", Some("0")),
        ("temp_blk_write_time", Some("12.75")),
        ("temp_block_bytes", Some("16384")),
    ])
}
pub fn fields(values: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(values.iter().map(|(name, value)| (name.to_string(), value.map(str::to_owned))))
}
