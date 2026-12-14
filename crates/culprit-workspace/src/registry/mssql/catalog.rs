use super::MssqlBinding;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::error::Result;
use culprit_mssql_provider::CatalogRead;
use culprit_read::SnapshotSource;
impl MssqlBinding {
    pub(super) fn catalog_source(
        &self,
        read: CatalogRead,
        request: &CollectionRequest,
    ) -> Result<Box<TelemetrySource>> {
        let binding = culprit_core::facts::mssql::prepare_catalog_capture(request, read)?;
        let native = self.0.open_catalog(read, &request.budget)?;
        Ok(Box::new(SnapshotSource::new(native, binding, request)?))
    }
}
