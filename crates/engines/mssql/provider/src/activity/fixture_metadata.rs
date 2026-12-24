//! Native Activity metadata shared by the reader fixtures.
use culprit_mssql_knowledge::activity::reads::held::fixture::waiter_row;

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub(crate) fn compiler_waiter() -> culprit_mssql_knowledge::activity::MssqlActivityPoint {
    super::rows::record(&waiter_row()).unwrap().unwrap().facts
}
