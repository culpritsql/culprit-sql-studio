//! Finish one admitted census with its original approval and redacted participants.
use super::capture::PendingActivityFrame;
use super::{ActivityApproval, ActivityReader, ActivityRecord};
use crate::activity::MssqlActivityPoint;
use crate::session::SqlServerSession;
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::activity::ActivityFrame;
pub async fn capture<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    profile: Option<&ActivityApproval>,
) -> Result<ActivityFrame<MssqlActivityPoint>> {
    let pending = match profile {
        Some(profile) => PendingActivityFrame::begin_profiled_census(reader, profile).await?,
        None => PendingActivityFrame::begin_census(reader).await?,
    };
    if !matches!(pending.baseline.frame.context.edition, 2 | 3 | 4 | 5 | 8) || pending.baseline.frame.context.major < 11
    {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let completed = pending.finish(reader).await?;
    Ok(ActivityFrame {
        context: completed.context,
        snapshot: completed.snapshot,
        rows: redacted_points(completed.frame.records),
    })
}

pub fn redacted_points(records: Vec<ActivityRecord>) -> Vec<MssqlActivityPoint> {
    let mut points: Vec<_> = records.into_iter().map(ActivityRecord::into_redacted_point).collect();
    points.sort_by(|a, b| a.key.cmp(&b.key));
    points
}
