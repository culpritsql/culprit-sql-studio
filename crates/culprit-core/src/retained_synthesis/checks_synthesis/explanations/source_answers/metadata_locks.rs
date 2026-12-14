//! The queue and its participants come from one checked activity frame.
use super::{Explanation, OriginalProjection, Result, Roster};
use crate::evidence::NativeProjection;
use crate::telemetry::MetadataLockContextAnswer;

pub(super) fn explain(
    original: &dyn OriginalProjection<NativeProjection>,
    answer: &MetadataLockContextAnswer,
    roster: &Roster,
) -> Result<Explanation> {
    if !original.is_read_complete() {
        let mut incident = Explanation::default();
        incident.add_limitation(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
        return Ok(incident);
    }
    let activity = crate::retained_synthesis::activity::recorded(original)?;
    let (report, frame) = crate::retained_synthesis::activity::blocking(&activity, roster)?;
    answer.retained_explanation(report.metadata_queue, &frame)
}
