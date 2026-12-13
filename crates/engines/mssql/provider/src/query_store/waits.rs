pub(crate) use culprit_mssql_knowledge::query_store::reads::waits::*;

#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::waits::semantics;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod tests;
