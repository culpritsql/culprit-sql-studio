//! Native statistics readers shared by interactive projection and background capture.
pub(crate) mod activity;
pub(crate) mod catalog {
    pub use culprit_pgwire_host::catalog::*;
    pub use culprit_postgres_knowledge::family::catalog::{DefinitionRead, DefinitionText, statistics_visible};
}
#[cfg(test)]
mod cleanup;
pub(crate) mod indexes;
pub(crate) mod instance;
pub(crate) mod jobs;
pub(crate) mod local_context;
pub(crate) mod memory;
pub(crate) mod metadata;
pub(crate) mod operational;
pub(crate) mod relations;
pub(crate) mod replication;
pub(crate) mod sequences;
pub(crate) mod sessions;
pub(crate) mod settings;
pub(crate) mod statements;
pub(crate) mod transaction_metadata;
use crate::{read::QueryRead, rows::Row};
use culprit_model::Result;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use culprit_postgres_knowledge::family::iso_micros as iso;
pub(crate) use culprit_postgres_knowledge::family::row_helpers::{invalid, json_oid, one, text};
use culprit_protocol::CollectionStop;

pub(crate) mod readable_secondary_recovery;

#[cfg(test)]
mod tests;
