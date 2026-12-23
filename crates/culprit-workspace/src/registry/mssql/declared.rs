//! Open the native request that answers a declared recipe. The ordinary, built-in and baseline routes all come here.
use super::{MssqlBinding, builtin_guard};
use crate::SourceProfileAdmission;
use culprit_core::facts::mssql::CaptureBinding;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::Result;
use culprit_mssql_provider::{
    GrantRequest, HeldRequest, HolderRequest, TaskSpaceRequest, WriterRequest,
    capture_recipes::{CaptureRead, Reader},
    request_work::{compiler::CompilerLookup, page_waits::capture::PagePopulation, workers::WorkerReadScope},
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
            Reader::PageHolders => self.held_source::<HolderRequest>(read, request, admission),
            Reader::PagePopulation => self.held_source::<PagePopulation>(read, request, admission),
            Reader::PageWriters => self.held_source::<WriterRequest>(read, request, admission),
            Reader::RequestMemory => self.held_source::<GrantRequest>(read, request, admission),
            Reader::TaskSpace => self.held_source::<TaskSpaceRequest>(read, request, admission),
            Reader::WorkerStarvation => self.held_source::<WorkerReadScope>(read, request, admission),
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
