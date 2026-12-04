//! SQLite checks and check-side helpers.

pub(crate) mod config;
pub(crate) mod logged_errors;
pub(crate) mod sqlite_wal;

pub(crate) fn config_cases(
    s: &culprit_core::SnapshotDraft,
    access: culprit_core::EngineAccess,
) -> Vec<crate::checks::config::ConfigCase<'_>> {
    if access.id() == culprit_core::engine_ids::SQLITE {
        config::decide(s).into_iter().map(crate::checks::config::ConfigCase::Sqlite).collect()
    } else {
        Vec::new()
    }
}
