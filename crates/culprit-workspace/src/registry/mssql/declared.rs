//! Open the native request that answers a declared recipe. The ordinary, built-in and baseline routes all come here.
use super::{MssqlBinding, builtin_guard};
use crate::SourceProfileAdmission;
use culprit_core::facts::mssql::CaptureBinding;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::Result;
use culprit_mssql_provider::{
    HeldRequest,
    capture_recipes::{CaptureRead, Reader},
    request_work::compiler::CompilerLookup,
};
use culprit_read::{FrozenSource, bind_profiled_source};

impl MssqlBinding {
    pub(super) fn declared_source(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        match read.reader {
            Reader::CompilerAdmission => self.held_source::<CompilerLookup>(read, request, admission),
        }
    }

    fn held_source<D>(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>>
    where
        D: CaptureBinding + HeldRequest<Frame = <D as CaptureBinding>::Frame> + 'static,
    {
        let guard = builtin_guard(request, admission)?;
        let (question, binding) = D::prepare(request)?;
        let reader = self.0.open_declared(read, question, &request.budget, guard.clone())?;
        let source = FrozenSource::from_binding(reader, binding)?;
        Ok(bind_profiled_source(source, guard))
    }
}
