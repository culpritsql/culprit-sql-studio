//! PostgreSQL settings populations and applicability of primary-only maintenance.

pub mod cohort;

use crate::family::settings::SettingsRead;

const SCAN_NAMES: &[&str] = &[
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
const ADVICE_NAMES: &[&str] = &["wal_compression", "constraint_exclusion", "max_slot_wal_keep_size"];
const COLLECTION_NAMES: &[&str] = &[
    "max_parallel_workers_per_gather",
    "statement_timeout",
    "lock_timeout",
    "default_transaction_read_only",
    "application_name",
    "track_activities",
    "stats_fetch_consistency",
];

pub const SCAN: SettingsRead = SettingsRead::new(&[SCAN_NAMES]);
pub const ADVICE: SettingsRead = SettingsRead::new(&[ADVICE_NAMES]);
pub const SELECTED: SettingsRead = SettingsRead::new(&[SCAN_NAMES, ADVICE_NAMES, COLLECTION_NAMES]);

const PRIMARY_MAINTENANCE_SETTINGS: &[&str] = &[
    "autovacuum",
    "autovacuum_vacuum_scale_factor",
    "autovacuum_analyze_scale_factor",
    "autovacuum_vacuum_threshold",
    "autovacuum_vacuum_max_threshold",
    "autovacuum_analyze_threshold",
    "autovacuum_multixact_freeze_max_age",
    "autovacuum_freeze_max_age",
];

pub fn applies_to_role(name: &str, database_writable: Option<bool>) -> bool {
    !PRIMARY_MAINTENANCE_SETTINGS.contains(&name) || database_writable == Some(true)
}

pub fn normalize_version(raw_version: &str) -> Option<String> {
    const MIN_POSTGRES_SETTINGS_VERSION_NUM: u32 = 90_600;
    let version = raw_version.parse::<u32>().ok().filter(|n| n.to_string() == raw_version)?;
    if version < MIN_POSTGRES_SETTINGS_VERSION_NUM {
        return None;
    }
    Some(if version >= 100_000 {
        format!("{}.{}", version / 10_000, version % 10_000)
    } else {
        format!("{}.{}.{}", version / 10_000, version / 100 % 100, version % 100)
    })
}
