//! Native statistics readers shared by interactive projection and background capture.
pub mod activity;
pub mod catalog {
    pub use crate::family::catalog::{DefinitionRead, DefinitionText, Withheld};
    pub use culprit_protocol::CatalogDefinitionKind as Kind;
}
pub mod indexes;
pub mod instance;
pub mod jobs;
pub mod local_context;
pub mod memory;
pub mod metadata;
pub mod operational;
pub mod relations;
pub mod replication;
pub mod sequences;
pub mod sessions;
pub mod settings;
pub mod statements;
pub mod subscription_writers;
pub mod transaction_metadata;
#[cfg(any(test, feature = "native-test-support"))]
pub use crate::family::iso_micros as iso;
pub use crate::family::row_helpers::{invalid, json_oid, one, text};
use culprit_model::Result;
use culprit_protocol::CollectionStop;
use culprit_protocol::text_query::{QueryRead, Row};

pub mod readable_secondary_recovery;

#[cfg(test)]
mod tests;
