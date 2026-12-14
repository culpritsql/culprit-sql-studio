//! Select a bounded file read and bind its native rows to the common snapshot pager.

use super::{SqliteBinding, recipes};
use culprit_core::{TelemetryProvider, facts::sqlite::selected::SelectedPageBinding, read_adapter::SnapshotSource};
use culprit_model::Result;

#[async_trait::async_trait]
impl TelemetryProvider for SqliteBinding {
    fn telemetry_source(
        &self,
        input: culprit_core::TelemetryRequest<'_>,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let request = input.require_ordinary()?;
        request.validate()?;
        let recipe = recipes::select(request)?;
        let request = recipes::bounded_request(request, &recipe);
        let native = self.0.capture_reader(recipe.read.dataset, &request.budget)?;
        Ok(Box::new(SnapshotSource::new(native, SelectedPageBinding, &request)?))
    }
}
