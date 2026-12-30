//! Finish one admitted census with its original approval and redacted participants.
mod declared;
#[cfg(any(test, feature = "native-test-support"))]
mod fixture;
pub(super) use declared::TRANSACTIONS;
pub use declared::{DatabaseActivity, InstanceActivity};

use super::capture::{CompletedActivityFrame, PendingActivityFrame};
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
    if !pending.baseline.frame.context.version()?.supports_catalog() {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let CompletedActivityFrame { context, mut snapshot, mut frame, reservations, .. } = pending.finish(reader).await?;
    // The poll has its answer, so this can only add to it.
    snapshot.coverage.query_memory = reader.ask_memory_queues_last(&mut frame, reservations, true).await?;
    Ok(ActivityFrame { context, snapshot, rows: redacted_points(frame.records) })
}

pub fn redacted_points(records: Vec<ActivityRecord>) -> Vec<MssqlActivityPoint> {
    let mut points: Vec<_> = records.into_iter().map(ActivityRecord::into_redacted_point).collect();
    points.sort_by(|a, b| a.key.cmp(&b.key));
    points
}

#[cfg(test)]
mod tests;
