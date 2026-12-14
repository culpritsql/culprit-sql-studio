//! Bind the settled SQL Server census at the native host.

use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_protocol::activity::ActivityFrame;

pub fn bind_census(frame: ActivityFrame<MssqlActivityPoint>) -> Result<FrozenObservation> {
    crate::read_adapter::activity_frame(
        frame,
        culprit_mssql::ID,
        crate::source_id::SESSIONS,
        super::bind_activity_point,
    )
}

pub fn require_census_selection(request: &CollectionRequest) -> Result<()> {
    request.validate()?;
    if request.selection != CollectionSelection::plain_activity() {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}

pub fn prepare_census_capture(request: &CollectionRequest) -> Result<FrozenBinding<ActivityFrame<MssqlActivityPoint>>> {
    require_census_selection(request)?;
    Ok(FrozenBinding::new(request.clone(), |frame, _| bind_census(frame)))
}

pub fn activity_read_approval<G>(
    guard: G,
    builtin_policy: Option<&BuiltinRecipeSafety>,
    verify_builtin: impl FnOnce(&BuiltinRecipeSafety) -> Result<bool>,
) -> Result<culprit_mssql::activity::profile::ActivityReadApproval<G>> {
    use culprit_mssql::activity::profile::ActivityReadApproval;
    if let Some(policy) = builtin_policy {
        if !verify_builtin(policy)? {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(ActivityReadApproval::Builtin(guard))
    } else {
        Ok(ActivityReadApproval::Measured(guard))
    }
}
