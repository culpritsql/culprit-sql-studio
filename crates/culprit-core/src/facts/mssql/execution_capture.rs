//! Reattach the exact admitted activity and source-read receipt to the native execution profile.

use super::capture_binding::CaptureBinding;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::MssqlFact;
use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::execution_profile::{NativeExecutionFocus, NativeExecutionPoint};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);

fn bind_execution_read(point: Box<NativeExecutionPoint>, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = request.selection.captured_read(&point.context)?;
    let point = focus.execution_prerequisite().ok_or_else(invalid)?.bind_profile(*point)?;
    let description = focus.snapshot_description(
        QUESTION,
        point.context.clone(),
        culprit_mssql::request_work::execution_profile::observed_coverage(),
    )?;
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    let record =
        super::operational_capture::native_sample(&description.source, MssqlFact::MssqlCurrentExecutionProfile(point))?;
    Ok(FrozenObservation { description, records: vec![TelemetryRecord::Operational(record)] })
}

impl CaptureBinding for NativeExecutionFocus {
    type Frame = Box<NativeExecutionPoint>;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let (focus, scope) = request.selection.local_read(QUESTION)?;
        focus.execution_prerequisite().ok_or_else(invalid)?.native_focus(scope)
    }

    fn bind(read: Box<NativeExecutionPoint>, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_execution_read(read, request)
    }
}
