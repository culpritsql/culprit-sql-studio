#[cfg(test)]
use super::*;
#[cfg(test)]
use culprit_mssql_knowledge::resources::readable_history::MssqlResourceReplicaRole;
#[cfg(test)]
use culprit_mssql_knowledge::row::invalid_data;

#[cfg(any(test, feature = "native-test-support"))]
pub(super) mod replay_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use replay_fixture::readonly_history_fixture;
#[cfg(test)]
mod tests;
