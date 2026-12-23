//! What the SQL Server Agent read and its scan share, and the servers that qualify them.
#[cfg(test)]
use culprit_model::SharedResourceKind;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use culprit_mssql_knowledge::agent_jobs::reads::bounded_budget;
#[cfg(test)]
use culprit_mssql_knowledge::agent_jobs::reads::{ReadSubject, capture};
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::jobs::collect_from;
#[cfg(test)]
use culprit_protocol::{CollectionStop, SourceShutdown};
#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod native_tests;
