//! Bind the protocol settings and driver graph to the selected native statements.
mod drivers;
use culprit_model::Result;
pub use culprit_mssql_knowledge::safety::GuardedRead;
use culprit_protocol::CollectionBudget;

pub fn fingerprint(read: GuardedRead, budget: &CollectionBudget) -> Result<String> {
    let templates = read.templates(budget)?;
    Ok(culprit_protocol::declared_read_fingerprint(
        drivers::DRIVERS,
        &[("session", crate::conn::STATS_SESSION_SETUP)],
        templates.iter().map(String::as_str),
    ))
}
