//! Bind the settled SQL Server census at the native host.

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::activity::ActivityFrame;

pub fn bind_census(frame: ActivityFrame<MssqlActivityPoint>) -> Result<FrozenObservation> {
    FrozenObservation::activity(frame, culprit_mssql::ID, crate::source_id::SESSIONS, super::bind_activity_point)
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
    let guard = admission.open_guard(request)?;
    if let Some(policy) = admission.builtin_policy() {
        if !verify_builtin(policy)? {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(ActivityReadApproval::Builtin(guard))
    } else {
        Ok(ActivityReadApproval::Measured(guard))
    }
}
