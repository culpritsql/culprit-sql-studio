//! Reattach the exact admitted activity and source-read receipt to the native execution profile.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::MssqlFact;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::execution_profile::{NativeExecutionFocus, NativeExecutionPoint};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile);

pub fn execution_profile_request(request: &CollectionRequest) -> Result<NativeExecutionFocus> {
    request.validate()?;
    let (focus, scope) = request.selection.local_read(QUESTION)?;
    focus.execution_prerequisite().ok_or_else(invalid)?.native_focus(scope)
}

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

pub fn bind_execution_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = Box<NativeExecutionPoint>, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<Box<NativeExecutionPoint>, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_execution_read), request)
}
