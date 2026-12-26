//! Bind the settled SQL Server census at the native host.

use super::capture_binding::CaptureBinding;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_mssql::activity::reads::{census_scope::CensusScope, held::telemetry::participants::Census};
use culprit_protocol::activity::ActivityFrame;

pub(crate) fn bind_census(frame: ActivityFrame<MssqlActivityPoint>) -> Result<FrozenObservation> {
    culprit_core::adapter_capture::activity_frame(
        frame,
        culprit_mssql::ID,
        culprit_core::source_id::SESSIONS,
        super::bind_activity_point,
    )
}

pub(crate) fn activity_read_approval<G>(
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

impl CaptureBinding for Census {
    type Frame = ActivityFrame<MssqlActivityPoint>;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        if request.selection != CollectionSelection::plain_activity() {
            return Err(culprit_mssql::row::invalid_data());
        }
        Ok(Self { scope: CensusScope::from_subject(&request.subject)?, profile: None })
    }

    fn bind(read: ActivityFrame<MssqlActivityPoint>, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_census(read)
    }
}
