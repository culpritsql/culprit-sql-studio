use super::{MssqlBinding, builtin_guard};
use crate::SourceProfileAdmission;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::error::Result;
use culprit_mssql_provider::{CacheRead, require_retained_cache_budget};
use culprit_read::{SnapshotSource, bind_profiled_source};
impl MssqlBinding {
    pub(super) fn cache_source(
        &self,
        read: CacheRead,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        if admission.is_some() {
            require_retained_cache_budget(&request.budget)?;
        }
        let guard = builtin_guard(request, admission)?;
        let (binding, focus) = culprit_core::facts::mssql::CacheBinding::admit(request, read)?;
        let reader = self.0.open_cache(read, &request.budget, focus, guard.clone())?;
        let source = SnapshotSource::new(reader, binding, request)?;
        Ok(bind_profiled_source(source, guard))
    }
}
