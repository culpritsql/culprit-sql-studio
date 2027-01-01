//! Attach the admitted worker question to a settled native task and request population.

use culprit_mssql_portable::capture::MssqlQuestion;

use super::{CaptureBinding, MssqlFact, bind_activity_point};
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_mssql::request_work::workers::{WorkerReadScope, WorkerStarvationRead};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);

impl CaptureBinding for WorkerReadScope {
    type Frame = WorkerStarvationRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let (focus, execution) = request.selection.selected_read(QUESTION)?;
        Self::for_target(&focus.target, execution)
    }

    fn bind(read: WorkerStarvationRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let coverage = read.coverage();
        let focus = request.selection.captured_read(&read.point.context, coverage.hidden_start.as_deref())?;
        let point = read.point.map_requests(bind_activity_point);
        let description =
            culprit_core::adapter_capture::read_description(focus, QUESTION, point.context.clone(), coverage)?;
        let record =
            super::operational::native_sample(&description.source, MssqlFact::MssqlWorkerStarvation(Box::new(point)))?;
        Ok(FrozenObservation { description, records: vec![TelemetryRecord::Operational(record)] })
    }
}
