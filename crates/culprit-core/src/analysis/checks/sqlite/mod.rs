//! SQLite checks and check-side helpers.

pub(crate) mod config;
pub(crate) mod logged_errors;
pub(crate) mod sqlite_wal;

pub(crate) fn config_cases(
    s: &crate::SnapshotDraft,
    access: crate::EngineAccess,
) -> Vec<crate::analysis::checks::config::ConfigCase<'_>> {
    if access.id() == crate::engine_ids::SQLITE {
        config::decide(s).into_iter().map(crate::analysis::checks::config::ConfigCase::Sqlite).collect()
    } else {
        Vec::new()
    }
}
