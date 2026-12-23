//! Driver bindings and fixtures for declared resource reads.
#[cfg(test)]
mod admission;
pub(crate) mod managed_instance;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod pool;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::reads::history::*;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support;
