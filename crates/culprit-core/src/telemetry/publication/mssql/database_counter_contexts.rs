//! Only an authenticated original source can restore the selected counter population's native database proof.
use crate::telemetry::CollectionDescription;
use culprit_model::Result;
use serde_json::Value;

pub fn restore(details: &mut Value, source: &CollectionDescription) -> Result<()> {
    source.restore_database_counter_reference(details)
}

impl CollectionDescription {
    pub(in crate::telemetry::publication) fn restore_database_counter_reference(
        &self,
        details: &mut Value,
    ) -> Result<()> {
        culprit_mssql::publication_references::restore_database_counter(details, || self.database_counter_read())
    }
}
