use super::{MssqlBinding, bind_source_metrics};
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::error::Result;
use culprit_mssql_provider::CatalogRead;
impl MssqlBinding {
    pub(super) fn catalog_source(
        &self,
        read: CatalogRead,
        request: &CollectionRequest,
    ) -> Result<Box<dyn TelemetrySource>> {
        let native = self.0.open_catalog(read, &request.budget)?;
        Ok(Box::new(culprit_core::facts::mssql::bind_catalog_capture(native, request, read, bind_source_metrics)?))
    }
}
