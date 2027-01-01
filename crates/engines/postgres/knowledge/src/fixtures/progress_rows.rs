//! How far the command of session 42 is.
use super::{
    scripted::{AT, BACKEND, REQUEST},
    sessions,
};
use crate::{
    family::scripted::{Answers, row},
    maintenance_progress::{PROGRESS_VIEWS, VACUUM_PROGRESS_SOURCE},
};
use culprit_protocol::text_query::Row;

fn of_the_session(columns: &[(&str, Option<&str>)]) -> Row {
    let session = [
        ("pid", Some("42")),
        ("database_oid", Some("16384")),
        ("relation_oid", Some("17001")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("observed_at", Some(AT)),
    ];
    row(&[&session, columns].concat())
}

pub fn vacuum() -> Answers {
    let progress = of_the_session(&[
        ("phase", Some("scanning heap")),
        ("heap_blks_total", Some("4711")),
        ("heap_blks_scanned", Some("733")),
        ("heap_blks_vacuumed", Some("0")),
        ("index_vacuum_count", Some("0")),
        ("max_dead_tuples", None),
        ("num_dead_tuples", None),
        ("max_dead_tuple_bytes", Some("67108864")),
        ("dead_tuple_bytes", Some("65536")),
        ("num_dead_item_ids", Some("311")),
        ("indexes_total", Some("0")),
        ("indexes_processed", Some("0")),
        ("cost_delay_ms", None),
    ]);
    let elsewhere = PROGRESS_VIEWS.iter().filter(|view| **view != VACUUM_PROGRESS_SOURCE);
    elsewhere
        .fold(Answers::default().to([format!("pg_catalog.{VACUUM_PROGRESS_SOURCE} p")], [progress]), |answers, view| {
            answers.to([format!("pg_catalog.{view} p")], [])
        })
}

/// The server reports a COPY from 14 on.
pub fn copy(version: u32) -> Answers {
    let progress = of_the_session(&[
        ("command", Some("COPY TO")),
        ("type", Some("PIPE")),
        ("bytes_processed", Some("734003200")),
        ("bytes_total", Some("0")),
        ("tuples_processed", Some("20411")),
        ("tuples_excluded", Some("0")),
        ("tuples_skipped", None),
    ]);
    sessions::selected(version).to(["pg_catalog.pg_stat_progress_copy p"], [progress])
}
