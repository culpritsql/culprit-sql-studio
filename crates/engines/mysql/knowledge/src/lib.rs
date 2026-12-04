//! Declared MySQL and MariaDB reads and pure interpretation of their typed results.
//! The provider supplies the native session, authenticates the source, and settles the read.

pub use culprit_mysql_portable::ID;
use culprit_protocol::CollectionStop;

pub mod activity;
pub mod catalog;
pub mod checks;
pub mod galera;
pub mod jobs;
pub mod operations;
pub mod reads;
pub mod replication;
pub mod workload;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

fn label(value: &str) -> bool {
    culprit_model::ids::valid_evidence_key(value) && !value.trim().is_empty()
}

#[cfg(test)]
mod tests;
