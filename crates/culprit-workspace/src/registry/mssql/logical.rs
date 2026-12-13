use super::{MssqlBinding, bind_source_metrics, builtin_guard};
#[cfg(feature = "collector")]
use culprit_core::telemetry::NativeDataset;
use culprit_core::{
    facts::mssql::LogicalBinding,
    read_adapter::{GuardedTelemetrySource, SourceProfileGuard},
    telemetry::{CollectionRequest, SourceProfileAdmission, TelemetrySource},
};
use culprit_model::error::Result;
use culprit_mssql_provider::LogicalRead;

impl MssqlBinding {
    pub(super) fn logical_source(
        &self,
        read: LogicalRead,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Box<dyn TelemetrySource>> {
        let guard = builtin_guard(request, profile)?;
        let (binding, focus) = LogicalBinding::admit(request, read, bind_source_metrics)?;
        let native =
            self.0.open_logical(read, &request.budget, focus, guard.as_ref().map(SourceProfileGuard::native_guard))?;
        let source = binding.bind(native, request)?;
        match guard {
            Some(guard) => Ok(Box::new(GuardedTelemetrySource::new(source, guard))),
            None => Ok(Box::new(source)),
        }
    }
    #[cfg(feature = "collector")]
    pub(in crate::registry) fn qualification_source(
        &self,
        request: &CollectionRequest,
    ) -> Result<Box<dyn TelemetrySource>> {
        let read = LogicalRead::QueryCompilation;
        if request.collection()
            != culprit_core::telemetry::TelemetryCollection::Snapshot(culprit_core::telemetry::SnapshotDataset::Native(
                NativeDataset::Mssql(read.dataset()),
            ))
        {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        let (binding, focus) = LogicalBinding::admit(request, read, bind_source_metrics)?;
        let native = self.0.measure_compilation(
            &request.budget,
            focus,
            culprit_core::facts::mssql::admit_qualification_phase,
        )?;
        Ok(Box::new(binding.bind(native, request)?))
    }
}
