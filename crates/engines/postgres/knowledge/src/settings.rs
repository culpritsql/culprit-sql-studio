//! PostgreSQL settings populations and applicability of primary-only maintenance.

pub mod cohort;

use crate::family::settings::SettingsRead;
use culprit_check_kit::query_health::{ImageCompression, StatementPolicy};
use culprit_model::catalog::Setting;

pub const STATEMENT_POLICY: StatementPolicy =
    StatementPolicy { image_compression, family: crate::family::statement_family::POLICY, ..StatementPolicy::EMPTY };

const WAL_COMPRESSION: &str = "wal_compression";

/// A server-wide measurement requires one unambiguous server setting.
pub(crate) fn server_setting<'a>(settings: &'a [Setting], name: &str) -> Option<&'a Setting> {
    let mut candidates = settings.iter().filter(|s| s.name.eq_ignore_ascii_case(name));
    let setting = candidates.next()?;
    (candidates.next().is_none() && setting.scope.eq_ignore_ascii_case("server")).then_some(setting)
}

pub(crate) const IO_TIMING: &str = "track_io_timing";

pub(crate) fn io_timing_disabled(settings: &[Setting]) -> bool {
    server_setting(settings, IO_TIMING).is_some_and(Setting::is_off)
}

pub(crate) fn timing_change(
    server: &culprit_model::ServerInfo,
    profile: &culprit_model::Profile,
) -> culprit_model::SettingChange {
    culprit_check_kit::settings::setting_change(server, IO_TIMING, &profile.setting_on(), profile)
}

fn image_compression(settings: &[Setting]) -> Option<ImageCompression> {
    let setting = server_setting(settings, WAL_COMPRESSION)?;
    if setting.is_off() {
        return Some(ImageCompression::Disabled { setting: WAL_COMPRESSION });
    }
    match setting.value.trim().to_ascii_lowercase().as_str() {
        "on" | "1" | "true" | "yes" | "pglz" | "lz4" | "zstd" => Some(ImageCompression::Enabled),
        _ => None,
    }
}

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
const ADVICE_NAMES: &[&str] = &[WAL_COMPRESSION, "constraint_exclusion", "max_slot_wal_keep_size"];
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
