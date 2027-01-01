use culprit_protocol::text_query::Row;
use std::collections::{BTreeMap, VecDeque};

pub const BACKEND: &str = "2026-11-15T08:00:00.000001Z";
pub const REQUEST: &str = "2026-11-15T09:00:00.000002Z";
pub const AT: &str = "2026-11-15T10:00:00.000003Z";
/// When somebody last set the counters back.
pub const COUNTED_SINCE: &str = "2026-11-14T01:00:00Z";

pub fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(key, value)| ((*key).into(), value.map(str::to_owned))))
}
/// These rows as one answer. A server sends every column with each row, and NULL where the row says nothing.
pub fn one_answer(rows: &[Row]) -> Vec<Row> {
    let mut columns: Vec<&str> = vec![];
    for (name, _) in rows.iter().flat_map(Row::fields) {
        if !columns.contains(&name) {
            columns.push(name);
        }
    }
    let value = |row: &Row, column: &str| row.value(column).flatten().map(str::to_owned);
    rows.iter()
        .map(|row| Row::from_fields(columns.iter().map(|column| ((*column).to_owned(), value(row, column)))))
        .collect()
}
pub fn metadata_with(standby: &str, started: &str) -> Row {
    metadata_on_version(180_000, standby, started)
}
pub fn metadata_on_version(version: u32, standby: &str, started: &str) -> Row {
    metadata_with_visibility(version, standby, started, true)
}
pub fn metadata_with_visibility(version: u32, standby: &str, started: &str, visible: bool) -> Row {
    metadata_at(version, standby, started, visible, AT)
}
pub fn metadata_at(version: u32, standby: &str, started: &str, visible: bool, at: &str) -> Row {
    let build = format!("PostgreSQL {}.0", version / 10_000);
    let version = version.to_string();
    row(&[
        ("build", Some(&build)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("version", Some(&version)),
        ("block_bytes", Some("8192")),
        ("standby", Some(standby)),
        ("started_at", Some(started)),
        ("observed_at", Some(at)),
        ("full_visibility", Some(if visible { "t" } else { "f" })),
        ("replay_pause_requested_access", Some("f")),
        ("replay_pause_state_access", Some("f")),
        ("pgss_schema", None),
        ("pgss_columns", None),
        ("pgss_info", Some("f")),
    ])
}
pub fn member(address: &str) -> Row {
    member_at(address, AT)
}
pub fn member_at(address: &str, at: &str) -> Row {
    row(&[
        ("address", Some(address)),
        ("port", Some("5432")),
        ("system_identifier", Some("42")),
        ("observed_at", Some(at)),
    ])
}
pub fn actor(backend: &str, query: &str) -> Row {
    actor_with_pid("42", backend, query)
}
pub fn actor_with_pid(pid: &str, backend: &str, query: &str) -> Row {
    row(&[
        ("observed_at", Some(AT)),
        ("pid", Some(pid)),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(backend)),
        ("query_start", Some(query)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("2000")),
        ("current_sql", Some("CREATE INDEX ix ON shop_items(id)")),
    ])
}
/// The lock that session 42 waits for, and by process ID who is in front of it and whether the read has that session.
pub fn lock_point(locktype: &str, mode: &str, owners: &[(&str, bool)]) -> Row {
    let waited_ms = if locktype == "relation" { "60000" } else { "1" };
    lock_point_at(AT, waited_ms, locktype, mode, owners)
}
pub fn lock_point_at(at: &str, waited_ms: &str, locktype: &str, mode: &str, owners: &[(&str, bool)]) -> Row {
    let relation = locktype == "relation";
    let matched_owners = owners.iter().filter(|(_, matched)| *matched).count();
    let snapshot_rows = (matched_owners + 1).to_string();
    let blockers = owners
        .iter()
        .map(|(pid, matched)| {
            serde_json::json!({
                "pid": pid,
                "actor_matches": matched,
                "single_backend": matched,
                "active": false,
                "wait_event_type": null,
                "wait_event": null,
                "granted": if relation && *matched { vec!["AccessShareLock"] } else { vec![] },
                "waiting": Vec::<String>::new(),
            })
        })
        .collect::<Vec<_>>();
    let blockers = serde_json::to_string(&blockers).unwrap();
    row(&[
        ("pid", Some("42")),
        ("observed_at", Some(at)),
        ("waiter_matches", Some("true")),
        ("single_backend", Some("true")),
        ("actor_rows", Some(&snapshot_rows)),
        ("snapshot_rows", Some(&snapshot_rows)),
        ("blockers_complete", Some("true")),
        ("mode", Some(mode)),
        ("locktype", Some(locktype)),
        ("database_oid", relation.then_some("16384")),
        ("relation_oid", relation.then_some("16420")),
        ("object", relation.then_some("public.orders")),
        ("index_name", None),
        ("elapsed_ms", Some(waited_ms)),
        ("owners", Some(&blockers)),
    ])
}
pub fn statement_of(pid: &str, text: &str, cut: bool) -> Row {
    row(&[
        ("pid", Some(pid)),
        ("query", Some(text)),
        ("query_bytes", Some(&text.len().to_string())),
        ("query_cut", Some(if cut { "true" } else { "false" })),
    ])
}
pub fn progress() -> Row {
    native_progress(&[
        ("index_oid", Some("0")),
        ("command", Some("CREATE INDEX")),
        ("phase", Some("building index: scanning table")),
        ("blocks_total", Some("9007199254740993")),
        ("blocks_done", Some("0")),
        ("tuples_total", None),
        ("tuples_done", None),
        ("lockers_total", None),
        ("lockers_done", None),
        ("current_locker_pid", Some("0")),
    ])
}

pub fn native_progress(fields: &[(&str, Option<&str>)]) -> Row {
    let mut values = [
        ("pid", Some("42")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("observed_at", Some(AT)),
        ("database_oid", Some("16384")),
        ("relation_oid", Some("16420")),
    ]
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    values.extend(fields.iter().copied());
    row(&values.into_iter().collect::<Vec<_>>())
}

pub fn vacuum_progress(version: u32, changes: &[(&str, Option<&str>)]) -> Row {
    let mut fields = vec![
        ("phase", Some("scanning heap")),
        ("heap_blks_total", Some("9007199254740993")),
        ("heap_blks_scanned", Some("2")),
        ("heap_blks_vacuumed", Some("0")),
        ("index_vacuum_count", Some("0")),
        ("max_dead_tuples", (version < 170_000).then_some("291")),
        ("num_dead_tuples", (version < 170_000).then_some("0")),
        ("max_dead_tuple_bytes", (version >= 170_000).then_some("9007199254740993")),
        ("dead_tuple_bytes", (version >= 170_000).then_some("0")),
        ("num_dead_item_ids", (version >= 170_000).then_some("1")),
        ("indexes_total", (version >= 170_000).then_some("2")),
        ("indexes_processed", (version >= 170_000).then_some("0")),
        ("cost_delay_ms", (version >= 180_000).then_some("0.125")),
    ];
    fields.extend_from_slice(changes);
    native_progress(&fields)
}

pub fn analyze_progress(changes: &[(&str, Option<&str>)]) -> Row {
    let mut fields = vec![
        ("phase", Some("acquiring inherited sample rows")),
        ("sample_blks_total", Some("9007199254740993")),
        ("sample_blks_scanned", Some("0")),
        ("ext_stats_total", Some("2")),
        ("ext_stats_computed", None),
        ("child_tables_total", Some("4")),
        ("child_tables_done", Some("1")),
        ("current_child_table_relid", Some("16421")),
        ("cost_delay_ms", Some("0")),
    ];
    fields.extend_from_slice(changes);
    native_progress(&fields)
}

pub fn cluster_progress(command: &str, changes: &[(&str, Option<&str>)]) -> Row {
    let mut fields = vec![
        ("phase", Some("rebuilding index")),
        ("command", Some(command)),
        ("index_oid", Some("0")),
        ("heap_tuples_scanned", Some("9007199254740993")),
        ("heap_tuples_written", Some("0")),
        ("heap_blks_total", None),
        ("heap_blks_scanned", None),
        ("index_rebuild_count", Some("1")),
    ];
    fields.extend_from_slice(changes);
    native_progress(&fields)
}

pub fn copy_progress(changes: &[(&str, Option<&str>)]) -> Row {
    let mut fields = vec![
        ("command", Some("COPY FROM")),
        ("type", Some("PIPE")),
        ("bytes_processed", Some("9007199254740993")),
        ("bytes_total", Some("0")),
        ("tuples_processed", Some("9007199254740993")),
        ("tuples_excluded", Some("0")),
        ("tuples_skipped", None),
    ];
    fields.extend_from_slice(changes);
    native_progress(&fields)
}

pub use culprit_protocol::text_query::scripted::Reader;

pub fn scripted_reader() -> Reader {
    progress_reader(180_000, 0, Some(progress()))
}

pub fn progress_reader(version: u32, empty_views: usize, point: Option<Row>) -> Reader {
    let mut replies = VecDeque::from([
        Ok(vec![metadata_on_version(version, "f", "2026-11-14T00:00:00Z")]),
        Ok(vec![member("127.0.0.1")]),
        Ok(vec![actor(BACKEND, REQUEST)]),
    ]);
    replies.extend((0..empty_views).map(|_| Ok(vec![])));
    if let Some(point) = point {
        replies.push_back(Ok(vec![point]));
    }
    replies.extend([
        Ok(vec![actor(BACKEND, REQUEST)]),
        Ok(vec![metadata_on_version(version, "f", "2026-11-14T00:00:00Z")]),
        Ok(vec![member("127.0.0.1")]),
    ]);
    Reader { replies, ..Default::default() }
}
