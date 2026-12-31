//! Interactive PostgreSQL reads owned by Knowledge (recorded changes, session signals).
use crate::family::iso_seconds;
use crate::row_helpers::{flag, opt_text, text};
use crate::scan::CatalogChange;
use culprit_model::{events::EventTable, period::epoch};
use culprit_protocol::NativeRow;

/// The newest indexes that a scan keeps. The read asks for one more, to know whether there are older ones.
pub const RECORDED_MAX_INDEXES: usize = 200;

/// Whether the server rolled this whole statement back if it says that it cancelled it. That ends the statement's
/// transaction with an error, and once this server commits it, nobody can cancel it. A procedure or `VACUUM` commits several
/// times while it runs. Other servers don't share the transaction: `postgres_fdw` commits there just before the commit here,
/// one server after the other, and a statement can be cancelled in between. `dblink` commits at once.
pub fn is_rolled_back_if_cancelled(statement: &str) -> bool {
    let one_transaction = ["insert", "update", "delete", "merge", "with", "select"];
    culprit_model::sql::leading_keyword(statement).is_some_and(|verb| one_transaction.contains(&verb.as_str()))
}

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
         LIMIT {}",
        iso_seconds("pg_xact_commit_timestamp(i.xmin)"),
        RECORDED_MAX_INDEXES + 1
    )
}

pub fn decode_index_created(row: &impl NativeRow) -> Option<CatalogChange> {
    let at = opt_text(row, "at")?;
    let table = EventTable::new(text(row, "schema").ok()?, text(row, "table_name").ok()?);
    let index = text(row, "index_name").ok()?;
    Some(CatalogChange::IndexCreated { at, table, index })
}

/// Bound backend-signal statement (`$1::text[]` carries `[pid, backend_start]` plus optional `query_start` for Cancel).
/// WHERE shortens the native race; `pg_*_backend` accepts only a PID and does not atomically compare generations.
pub fn signal_backend_sql(action: culprit_model::SessionAction) -> &'static str {
    match action {
        culprit_model::SessionAction::Cancel => {
            "SELECT pg_catalog.pg_cancel_backend(a.pid) AS signalled FROM pg_catalog.pg_stat_activity a \
             WHERE a.pid=(($1::text[])[1])::integer AND a.backend_start=(($1::text[])[2])::timestamptz \
               AND a.datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) \
               AND a.backend_type='client backend' AND a.pid<>pg_catalog.pg_backend_pid() \
               AND COALESCE(a.application_name,'')<>'culprit' \
               AND a.state IN ('active','fastpath function call') AND a.query_start=(($1::text[])[3])::timestamptz"
        }
        culprit_model::SessionAction::Terminate => {
            "SELECT pg_catalog.pg_terminate_backend(a.pid) AS signalled FROM pg_catalog.pg_stat_activity a \
             WHERE a.pid=(($1::text[])[1])::integer AND a.backend_start=(($1::text[])[2])::timestamptz \
               AND a.datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) \
               AND a.backend_type='client backend' AND a.pid<>pg_catalog.pg_backend_pid() \
               AND COALESCE(a.application_name,'')<>'culprit'"
        }
    }
}

pub fn signal_backend_parameters(
    pid: u32,
    target: &culprit_protocol::SessionActionTarget,
    action: culprit_model::SessionAction,
) -> culprit_model::Result<Vec<String>> {
    let mut params = vec![pid.to_string(), target.activity.session.generation.clone()];
    if action == culprit_model::SessionAction::Cancel {
        let request = target.activity.request.as_ref().ok_or_else(culprit_protocol::SessionActionTarget::changed)?;
        params.push(request.generation.clone());
    }
    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::scripted::row;

    #[test]
    fn only_a_statement_in_one_transaction_is_rolled_back_as_a_whole() {
        for rolled_back in
            ["UPDATE t SET a=1", "-- why\nDELETE FROM t", "WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x"]
        {
            assert!(is_rolled_back_if_cancelled(rolled_back), "{rolled_back}");
        }
        for may_stay in
            ["CALL move_stock()", "DO $$ BEGIN COMMIT; END $$", "VACUUM t", "CREATE INDEX CONCURRENTLY i ON t(a)", ""]
        {
            assert!(!is_rolled_back_if_cancelled(may_stay), "{may_stay}");
        }
    }

    #[test]
    fn dated_index_requires_every_original_identifier() {
        let change = |schema, table, index| {
            decode_index_created(&row(&[
                ("schema", schema),
                ("table_name", table),
                ("index_name", index),
                ("at", Some("2026-01-01T00:00:00Z")),
            ]))
        };

        assert!(change(Some("public"), Some("orders"), Some("idx")).is_some());
        assert!(change(None, Some("orders"), Some("idx")).is_none());
        assert!(change(Some("public"), Some(""), Some("idx")).is_none());
        assert!(change(Some("public"), Some("orders"), None).is_none());
    }
}
