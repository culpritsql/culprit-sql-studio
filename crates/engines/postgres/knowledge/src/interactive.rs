//! Interactive PostgreSQL reads owned by Knowledge (recorded changes, session signals).
use crate::family::iso_seconds;
use crate::row_helpers::{flag, opt_text, string};
use crate::scan::CatalogChange;
use culprit_model::period::epoch;
use culprit_protocol::NativeRow;

pub const RECORDED_MAX_INDEXES: usize = 200;

pub fn recorded_reload_sql() -> String {
    format!(
        "SELECT {} AS reloaded, {} AS started, current_setting('track_commit_timestamp') AS commit_ts",
        iso_seconds("pg_conf_load_time()"),
        iso_seconds("pg_postmaster_start_time()")
    )
}

pub fn decode_reload_change(row: &impl NativeRow, since_t: f64) -> (Option<CatalogChange>, bool) {
    let reload = if let (Some(reloaded), Some(started)) =
        (opt_text(row, "reloaded"), opt_text(row, "started").as_deref().and_then(epoch))
        && let Some(t) = epoch(&reloaded)
        && t > since_t
        && t > started + 60.0
    {
        Some(CatalogChange::ConfigurationReloaded { at: reloaded })
    } else {
        None
    };
    (reload, flag(row, "commit_ts"))
}

/// Bind `since_utc` (`YYYY-MM-DD HH:MM:SS+00`) as `$1::text[]` element 1.
pub fn recorded_indexes_sql() -> String {
    format!(
        "SELECT n.nspname::text AS schema, t.relname::text AS table_name, i.relname::text AS index_name, ({})::text AS at
         FROM pg_class i
         JOIN pg_index x ON x.indexrelid = i.oid
         JOIN pg_class t ON t.oid = x.indrelid
         JOIN pg_namespace n ON n.oid = t.relnamespace
         WHERE i.relkind = 'i' AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
           AND pg_xact_commit_timestamp(i.xmin) > (($1::text[])[1])::timestamptz
         ORDER BY pg_xact_commit_timestamp(i.xmin) DESC
         LIMIT {RECORDED_MAX_INDEXES}",
        iso_seconds("pg_xact_commit_timestamp(i.xmin)")
    )
}

pub fn decode_index_created(row: &impl NativeRow) -> Option<CatalogChange> {
    let at = opt_text(row, "at")?;
    let table = format!("{}.{}", string(row, "schema"), string(row, "table_name"));
    let index = string(row, "index_name");
    Some(CatalogChange::IndexCreated { at, table, index })
}
