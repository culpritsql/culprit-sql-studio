//! PostgreSQL read declarations over a bounded transport. Credentials, connections
//! and cancellation remain with the driver that lends each session.
pub mod activity;
pub mod catalog;
pub mod focused;
pub mod freshness;
pub mod locks;
pub mod native;
pub mod operations;
pub mod paged;
pub mod pressure;
pub mod progress;
pub mod recorded;
pub mod safety;
pub mod sessions;
pub mod settings_profile;
pub mod signals;
pub mod snapshot;
pub mod statement_profile;
pub mod timescale;
pub mod workload;
use crate::{probe, scan_sources as sources};
use culprit_protocol::text_query as read;

#[cfg(test)]
fn fixture_owner() -> culprit_model::ResolvedEngine {
    let owner = &culprit_postgres_portable::ID;
    culprit_model::Roster::new([&culprit_postgres_portable::PROFILE], &[owner]).unwrap().require(owner).unwrap()
}
