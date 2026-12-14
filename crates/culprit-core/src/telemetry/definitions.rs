//! Host-scoped definition identity.
use super::{CollectionDescription, TelemetryRecord};
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_protocol::query_definitions::{DefinitionSource, QueryDefinition};

#[cfg(test)]
#[path = "definitions/source_tests.rs"]
mod source_tests;

impl From<&QueryDefinition> for TelemetryRecord {
    fn from(definition: &QueryDefinition) -> Self {
        Self::QueryDefinition(definition.clone())
    }
}

impl<'a> TryFrom<&'a TelemetryRecord> for &'a QueryDefinition {
    type Error = culprit_model::Error;

    fn try_from(record: &'a TelemetryRecord) -> Result<Self> {
        match record {
            TelemetryRecord::QueryDefinition(definition) => Ok(definition),
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

impl DefinitionSource for CollectionDescription {
    fn scoped_definition(&self, domain: &'static str, identity: &impl serde::Serialize) -> Result<String> {
        if !self.is_partition_qualified() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.scoped_id(domain, identity)
    }
}
