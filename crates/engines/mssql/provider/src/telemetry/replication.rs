//! What replication reads from scripted servers, and from the servers that qualify it.
#[cfg(any(test, feature = "native-test-support"))]
use crate::read::FrozenReader;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_model::Result;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mssql_knowledge::{
    replication::reads::capture::{Capture, ReplicationRequest},
    session::{FrozenRequest, Opening},
};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::{CollectionBudget, CollectionSubject};

#[cfg(any(test, feature = "native-test-support"))]
fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bounded("mssql.replication", caller)
}

#[cfg(any(test, feature = "native-test-support"))]
fn declaration(budget: CollectionBudget, host: &str, port: u16) -> Result<Capture> {
    let subject = CollectionSubject::Database;
    ReplicationRequest.capture(Opening {
        subject,
        budget,
        host: host.into(),
        port,
        approval: None,
        kept_failures: Default::default(),
    })
}

#[cfg(any(test, feature = "native-test-support"))]
type Reader<R> = FrozenReader<R, Capture>;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(feature = "native-test-support")]
pub use native_tests::{ReplicationQualificationHost, run_replication_qualification};
#[cfg(test)]
pub(super) mod tests;
