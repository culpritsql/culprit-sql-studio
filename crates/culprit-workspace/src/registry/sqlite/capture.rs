//! Select a bounded file read and bind its native rows to the common snapshot pager.

use super::{SqliteBinding, recipes};
use culprit_core::{TelemetryProvider, facts::sqlite::selected::SelectedPageBinding, read_adapter::SnapshotSource};
use culprit_model::error::{Error, ErrorCode, Result};

#[async_trait::async_trait]
impl TelemetryProvider for SqliteBinding {
    fn telemetry_source(
        &self,
        input: culprit_core::TelemetryRequest<'_>,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let request = input.require_ordinary()?;
        request.validate()?;
        request.subject.require_database()?;
        let recipe = recipes::select(request)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))?;
        let request = recipe.bounded_request(request);
        let native = self.0.capture_reader(recipe.native_dataset, &request.budget)?;
        Ok(Box::new(SnapshotSource::new(native, SelectedPageBinding, &request)?))
    }
}
