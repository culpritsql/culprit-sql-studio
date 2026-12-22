use super::{MssqlBinding, builtin_guard};
use crate::SourceProfileAdmission;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::error::Result;
use culprit_mssql_provider::{CatalogRead, QueryPlanPoint};
use culprit_read::{FrozenSource, SnapshotSource};
impl MssqlBinding {
    pub(super) fn replication_source(
        &self,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        let guard = builtin_guard(request, profile)?;
        let binding = culprit_core::facts::mssql::prepare_replication_capture(request)?;
        let reader = self.0.open_replication(&request.budget, guard)?;
        Ok(Box::new(FrozenSource::from_binding(reader, binding)?))
    }
    pub(super) fn query_plan_source(
        &self,
        point: QueryPlanPoint,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        let guard = builtin_guard(request, profile)?;
        let binding = culprit_core::facts::mssql::prepare_query_plan_capture(point, request)?;
        let reader = self.0.open_query_plan(point, &request.budget, guard)?;
        Ok(Box::new(FrozenSource::from_binding(reader, binding)?))
    }
    pub(super) fn missing_indexes_source(
        &self,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        let guard = builtin_guard(request, profile)?;
        let binding = culprit_core::facts::mssql::prepare_missing_index_capture(request)?;
        let reader = self.0.open_missing_indexes(&request.budget, guard)?;
        Ok(Box::new(FrozenSource::from_binding(reader, binding)?))
    }
    pub(super) fn catalog_source(
        &self,
        read: CatalogRead,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        let guard = builtin_guard(request, profile)?;
        let binding = culprit_core::facts::mssql::prepare_catalog_capture(request, read)?;
        let native = self.0.open_catalog(read, &request.budget, guard)?;
        Ok(Box::new(SnapshotSource::new(native, binding, request)?))
    }
}
