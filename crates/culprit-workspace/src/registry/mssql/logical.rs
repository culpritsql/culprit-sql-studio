use super::{MssqlBinding, builtin_guard};
use crate::SourceProfileAdmission;
#[cfg(feature = "collector")]
use culprit_core::telemetry::NativeDataset;
use culprit_core::{
    facts::mssql::LogicalBinding,
    telemetry::{CollectionRequest, TelemetrySource},
};
use culprit_model::error::Result;
use culprit_mssql_provider::LogicalRead;
use culprit_read::{SnapshotSource, bind_profiled_source};

impl MssqlBinding {
    pub(super) fn logical_source(
        &self,
        read: LogicalRead,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        let guard = builtin_guard(request, profile)?;
        let (binding, focus) = LogicalBinding::admit(request, read)?;
        let native = self.0.open_logical(read, &request.budget, focus, guard.clone())?;
        let source = SnapshotSource::new(native, binding, request)?;
        Ok(bind_profiled_source(source, guard))
    }
    #[cfg(feature = "collector")]
    pub(in crate::registry) fn qualification_source(
        &self,
        request: &CollectionRequest,
    ) -> Result<Box<TelemetrySource>> {
        let read = LogicalRead::QueryCompilation;
        if request.collection()
            != culprit_core::telemetry::TelemetryCollection::Snapshot(culprit_core::telemetry::SnapshotDataset::Native(
                NativeDataset::Mssql(read.dataset()),
            ))
        {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        let (binding, focus) = LogicalBinding::admit(request, read)?;
        let native = self.0.measure_compilation(&request.budget, focus)?;
        Ok(Box::new(SnapshotSource::new(native, binding, request)?))
    }
}
