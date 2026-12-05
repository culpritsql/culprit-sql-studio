//! PostgreSQL allowlisted configuration reader built on shared `culprit-pgwire::settings`.
use super::*;
use culprit_core::{MeasurementScope, telemetry::*};

pub use culprit_pgwire_host::settings::parameter;
pub use culprit_postgres_knowledge::family::settings::query;

mod scan;
pub(crate) use scan::{CollectedSettings, scan};

pub(crate) const SETTINGS: &[&str] = &[
    "pg_stat_statements.max",
    "pg_stat_statements.track",
    "pg_stat_statements.track_planning",
    "shared_buffers",
    "wal_buffers",
    "work_mem",
    "maintenance_work_mem",
    "effective_cache_size",
    "random_page_cost",
    "seq_page_cost",
    "effective_io_concurrency",
    "max_connections",
    "autovacuum",
    "autovacuum_vacuum_scale_factor",
    "autovacuum_analyze_scale_factor",
    "autovacuum_vacuum_threshold",
    "autovacuum_vacuum_max_threshold",
    "autovacuum_analyze_threshold",
    "autovacuum_multixact_freeze_max_age",
    "autovacuum_freeze_max_age",
    "jit",
    "jit_above_cost",
    "track_io_timing",
    "track_wal_io_timing",
    "log_lock_waits",
    "default_statistics_target",
];
pub(crate) const ADVICE: &[&str] = &["wal_compression", "constraint_exclusion", "max_slot_wal_keep_size"];
const COLLECTION: &[&str] = &[
    "max_parallel_workers_per_gather",
    "statement_timeout",
    "lock_timeout",
    "default_transaction_read_only",
    "application_name",
    "track_activities",
    "stats_fetch_consistency",
];

pub(crate) fn capture_rows() -> u32 {
    (SETTINGS.len() + ADVICE.len() + COLLECTION.len()) as u32
}

fn capture_names() -> impl Iterator<Item = &'static str> {
    SETTINGS.iter().chain(ADVICE).chain(COLLECTION).copied()
}

pub(crate) fn capture_query(limit: usize) -> String {
    query(&capture_names().collect::<Vec<_>>(), limit)
}

pub(crate) fn capture_parameter() -> culprit_pgwire_host::ArrayParameter {
    parameter(capture_names())
}

pub(crate) fn decode(row: &Row) -> Result<SettingObservation> {
    culprit_pgwire_host::settings::decode_native(
        row,
        capture_names(),
        MeasurementScope::Server,
        culprit_postgres_knowledge::family::settings::scope,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capture_allowlist_excludes_credentials_and_retains_native_scope_and_units() {
        let sql = capture_query(1000);
        assert!(sql.contains("name=ANY($1::text[])"));
        let culprit_pgwire_host::ArrayParameter::Text(names) = capture_parameter() else {
            panic!("settings bind a text array");
        };
        assert!(names.iter().any(|name| name == "track_io_timing"));
        for excluded in ["primary_conninfo", "password"] {
            assert!(!sql.contains(excluded));
            assert!(!names.iter().any(|name| name.contains(excluded)));
        }
        let row = Row::from_fields(
            [
                ("name", Some("work_mem")),
                ("setting", Some("4096")),
                ("unit", Some("kB")),
                ("boot_value", Some("4096")),
                ("source", Some("session")),
                ("context", Some("user")),
                ("pending_restart", Some("f")),
            ]
            .into_iter()
            .map(|(key, value)| (key.into(), value.map(str::to_owned))),
        );
        let observation = decode(&row).unwrap();
        assert_eq!(observation.scope, MeasurementScope::Session);
        assert_eq!(observation.unit.as_deref(), Some("kB"));
        assert_eq!(observation.default_source, SettingDefaultSource::NativeValue);
        assert_eq!(observation.to_postgres_setting().unwrap().value, "4MB");
    }
}
