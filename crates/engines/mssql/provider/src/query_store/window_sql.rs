#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::window_sql::{
    FrozenWindow, MAX_INTERVALS, WindowVerification, fixture as tests, metadata_sql, metadata_sql_detail,
};
