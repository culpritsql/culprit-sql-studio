//! Reattach the exact admitted activity and source-read receipt to the native execution profile.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::{MssqlFact, current_work_origin};
use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{
    error_detail::CollectionStop,
    time::{ObservationBounds, SourceContinuity},
};
use culprit_mssql::request_work::execution_profile::{NativeExecutionFocus, NativeExecutionPoint};
use culprit_protocol::SourcePartition;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn execution_profile_focus(focus: &ActivityRequestFocus) -> Result<NativeExecutionFocus> {
    Ok(NativeExecutionFocus { origin: current_work_origin(focus)?, parent: focus.parent.clone() })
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
    execution_profile_focus(focus.execution_profile_request().ok_or_else(invalid)?)
}

pub fn bind_execution_point(
    native: Box<NativeExecutionPoint>,
    focus: &ActivityRequestFocus,
) -> Result<Box<MssqlCurrentExecutionProfilePoint>> {
    let origin = native.focus.origin.as_origin();
    if native.focus.parent != focus.parent
        || origin.actor != &focus.original.key
        || origin.statement_identity != &focus.statement_identity
        || origin.observed_at != focus.original_observed_at
    {
        return Err(invalid());
    }
    let point = Box::new(native.map_focus(|_| focus.clone()));
    point.is_valid().then_some(point).ok_or_else(invalid)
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
    let point = bind_execution_point(point, participant)?;
    let key = point.key()?;
    let context = point.context.clone();
    let source = crate::source_id::CURRENT_EXECUTION_PROFILE;
    let description = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentExecutionProfile)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![culprit_mssql::request_work::execution_profile::observed_coverage()],
            },
            focus.question,
            focus.key()?,
            Box::new(context),
        ),
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    let record = TelemetryRecord::Operational(Observation::engine_sample(
        source,
        key,
        MssqlFact::MssqlCurrentExecutionProfile(point).into(),
    ));
    Ok(FrozenObservation { description, records: vec![record] })
}

pub fn bind_execution_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = Box<NativeExecutionPoint>, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<Box<NativeExecutionPoint>, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_execution_read), request)
}
