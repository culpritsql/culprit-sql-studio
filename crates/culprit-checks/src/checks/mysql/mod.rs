//! MySQL and MariaDB checks and check-side helpers.

pub(crate) mod cluster_health;
pub(crate) mod config;
pub(crate) mod missing_histogram;
pub(crate) mod row_lock_waits;

pub(crate) fn config_cases(
    s: &culprit_core::SnapshotDraft,
    access: culprit_core::EngineAccess,
) -> Vec<crate::checks::config::ConfigCase<'_>> {
    if access.id() == culprit_core::engine_ids::MYSQL {
        config::decide(s).into_iter().map(crate::checks::config::ConfigCase::Mysql).collect()
    } else {
        Vec::new()
    }
}
