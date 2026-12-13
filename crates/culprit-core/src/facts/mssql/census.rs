//! Bind the settled SQL Server census at the native host.

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::activity::ActivityFrame;
use culprit_protocol::{ActivitySnapshotDescription, NativeReadContext};

pub fn bind_census_description(
    context: &NativeReadContext,
    snapshot: ActivitySnapshotDescription,
) -> CollectionDescription {
    CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: crate::source_id::SESSIONS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(snapshot),
    }
}

pub fn bind_census(frame: ActivityFrame<MssqlActivityPoint>) -> Result<FrozenObservation> {
    let description = bind_census_description(&frame.context, frame.snapshot);
    if description.activity_read_context()? != frame.context {
        return Err(CollectionStop::InvalidPage.error());
    }
    let records = frame.rows.into_iter().map(super::bind_activity_point).map(TelemetryRecord::from).collect();
    Ok(FrozenObservation { description, records })
}

pub fn require_census_selection(request: &CollectionRequest) -> Result<()> {
    request.validate()?;
    if request.selection != CollectionSelection::plain_activity() {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}

pub fn bind_census_capture(
    reader: Box<
        dyn culprit_read::NativeFrozenCapture<Frame = ActivityFrame<MssqlActivityPoint>, Work = SourceReadMetrics>,
    >,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<ActivityFrame<MssqlActivityPoint>, SourceReadMetrics>>> {
    require_census_selection(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, |frame, _| bind_census(frame)), request)
}

pub fn activity_read_approval(
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
    verify_builtin: impl FnOnce(&BuiltinRecipeSafety) -> Result<bool>,
) -> Result<culprit_mssql::activity::profile::ActivityReadApproval<culprit_read::NativeProfileGuard>> {
    use culprit_mssql::activity::profile::ActivityReadApproval;
    let guard = crate::read_adapter::SourceProfileGuard::new(request, admission)?.native_guard();
    if let Some(policy) = admission.builtin_policy() {
        if !verify_builtin(policy)? {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(ActivityReadApproval::Builtin(guard))
    } else {
        Ok(ActivityReadApproval::Measured(guard))
    }
}
