//! One source check for activity exports and for frames reconstructed without row receipts.
use super::{ActivityScope, SourceObservation};
use crate::{
    ActivityCaptureHeader,
    activity::{ActivityBlockingFocusResult, ActivityFrameSource, ActivityLock, RequestPoint, RequestSession},
    invalid_page,
};
use culprit_model::{ActivityScopeBasis, MeasurementScope, Result, locate_error};

impl<Dataset, Settings, Profile, Request, Session, Lock, Scope, Fact>
    SourceObservation<
        Dataset,
        Settings,
        Profile,
        Request,
        ActivityBlockingFocusResult<RequestPoint<Session, Lock>>,
        Scope,
        Fact,
    >
where
    Session: RequestSession,
    Lock: ActivityLock,
    Fact: ActivityScope<ActivityBlockingFocusResult<RequestPoint<Session, Lock>>, Row = RequestPoint<Session, Lock>>,
{
    pub fn validate_activity_row(
        source: &impl ActivityFrameSource<RequestPoint<Session, Lock>, Observation = Self, NativeLock = Lock>,
        row: &RequestPoint<Session, Lock>,
    ) -> Result<()> {
        let observation = source.observation();
        let Self::Activity { snapshot, header, scope } = observation else {
            return Err(locate_error!(invalid_page(), "telemetry.export.activity_source_present"));
        };
        if let Some(resources) = row.wait.as_ref().and_then(|wait| wait.resources.as_ref())
            && resources
                .iter()
                .filter_map(|resource| resource.native.as_deref())
                .any(|native| !source.accepts_activity_lock(native))
        {
            return Err(locate_error!(invalid_page(), "telemetry.export.activity_locks_match_source"));
        }
        match (header, scope) {
            (Some(ActivityCaptureHeader::FocusedBlocking { result }), _) => {
                if !result.accepts_row(row) {
                    return Err(locate_error!(invalid_page(), "telemetry.export.focused_blocking_row_matches"));
                }
            }
            (Some(ActivityCaptureHeader::SourceRead(_)), Some(scope)) => {
                if !scope.accepts_activity_row(row) {
                    return Err(locate_error!(invalid_page(), "telemetry.export.source_read_activity_row_matches"));
                }
            }
            (None, None) => {}
            _ => return Err(locate_error!(invalid_page(), "telemetry.export.activity_source_shape_supported")),
        }
        let (target, partition) = source.target_partition();
        let in_scope = if snapshot.scope == MeasurementScope::Server || row.scope == ActivityScopeBasis::InstanceMember
        {
            row.scope == ActivityScopeBasis::InstanceMember
                && observation.has_qualified_instance_activity(target, partition)
        } else {
            target.database().is_none_or(|database| row.database_context_is_consistent(&database.database))
        };
        if !in_scope {
            return Err(locate_error!(invalid_page(), "telemetry.export.activity_row_matches_scope"));
        }
        Ok(())
    }
}
