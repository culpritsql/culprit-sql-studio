//! MySQL and MariaDB checks and check-side helpers.

pub(crate) mod cluster_health;
pub(crate) mod config;
pub(crate) mod missing_histogram;
pub(crate) mod row_lock_waits;

pub(crate) fn config_cases(
    s: &crate::SnapshotDraft,
    access: crate::EngineAccess,
) -> Vec<crate::analysis::checks::config::ConfigCase<'_>> {
    if access.id() == crate::engine_ids::MYSQL {
        config::decide(s).into_iter().map(crate::analysis::checks::config::ConfigCase::Mysql).collect()
    } else {
        Vec::new()
    }
}
