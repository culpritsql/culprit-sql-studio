//! Bind the native activity union to the authenticated stream and installed blocking interpreter.
use crate::BlockingReport;
use crate::evidence::{NativeProjection, NativeRange};
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, CollectionDescription, TelemetryRecord};
use culprit_evidence::original_projection::{OriginalProjection, activity::RecordedActivity};
use culprit_model::{Result, Roster};

pub(super) type Activity<'a> = RecordedActivity<'a, CollectionDescription, ActivityObservation>;

pub(super) fn recorded(original: &dyn OriginalProjection<NativeProjection>) -> Result<Activity<'_>> {
    Activity::bind::<NativeRange>(original, TelemetryRecord::activity_observation)
}

pub(super) fn frame<'a>(activity: &'a Activity<'_>) -> Result<ActivityFrameEvidence<'a>> {
    ActivityFrameEvidence::new(activity.source(), &activity.rows(), activity.is_read_complete())
}

pub(super) fn blocking<'a>(
    activity: &'a Activity<'_>,
    roster: &Roster,
) -> Result<(BlockingReport, ActivityFrameEvidence<'a>)> {
    crate::analysis::focused_blocking::report_and_frame(
        activity.source(),
        &activity.rows(),
        activity.is_read_complete(),
        roster,
    )
}
