use super::{MssqlBinding, bind_source_metrics, builtin_guard};
use culprit_core::{
    Result,
    read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
    telemetry::{CollectionRequest, SourceProfileAdmission, TelemetrySource},
};
use culprit_mssql_provider::{CacheRead, retained_cache_budget};
impl MssqlBinding {
    pub(super) fn cache_source(
        &self,
        read: CacheRead,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        if admission.is_some() && retained_cache_budget(&request.budget) != request.budget {
            return Err(culprit_mssql::row::invalid_data());
        }
        let guard = builtin_guard(request, admission)?;
        let (binding, focus) = culprit_core::facts::mssql::CacheBinding::admit(request, read, bind_source_metrics)?;
        let reader =
            self.0.open_cache(read, &request.budget, focus, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = binding.bind(reader, request)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }
}
