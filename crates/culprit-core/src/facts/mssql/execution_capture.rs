//! Reattach the exact admitted activity and source-read receipt to the native execution profile.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::MssqlFact;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::ObservationBounds};
use culprit_mssql::request_work::execution_profile::{NativeExecutionFocus, NativeExecutionPoint};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn execution_selection(request: &CollectionRequest) -> Result<(&SourceReadFocus, &SourceReadExecutionScope)> {
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    if focus.question != SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile)
        || !execution.accepts_question(focus.question)
        || execution.target() != focus.target
    {
        return Err(invalid());
    }
    Ok((focus, execution))
}

pub fn execution_profile_request(request: &CollectionRequest) -> Result<NativeExecutionFocus> {
    request.validate()?;
    let (focus, _) = execution_selection(request)?;
    NativeExecutionFocus::from_original(focus.execution_profile_request().ok_or_else(invalid)?)
}

fn bind_execution_read(point: Box<NativeExecutionPoint>, request: &CollectionRequest) -> Result<FrozenObservation> {
    let (focus, execution) = execution_selection(request)?;
    let participant = focus.execution_profile_request().ok_or_else(invalid)?;
    let prerequisite_until = focus.execution_profile_observed_until().ok_or_else(invalid)?;
    if !execution.matches_context(&point.context)
        || ObservationBounds::new(prerequisite_until, &point.context.observed_from).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = point.bind_original(participant)?;
    let description = focus.snapshot_description(
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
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
