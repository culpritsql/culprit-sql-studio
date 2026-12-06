//! Host-side binding contracts split from `culprit-mssql-provider`'s small domain module tests.
mod cached_definitions;
mod grants;
mod native_failures;
mod storage_io;

pub(super) fn mssql_owner() -> culprit_model::ResolvedEngine {
    culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap()
}
