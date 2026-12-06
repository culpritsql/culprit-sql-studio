//! A held SQL Server activity capture produces redacted native participants and retains its final profile witness.
use super::{ActivityReader, ActivityRecord, capture::PendingActivityFrame};
use crate::{SourceReadMetrics, read::NativeRead};
use culprit_core::read_adapter::SourceProfileGuard;
use culprit_model::{Error, ErrorCode, Result};
use culprit_mssql_knowledge::activity::MssqlActivityPoint;
use culprit_protocol::{NativeReadContext, SourceShutdown, activity::ActivityFrame};
use culprit_read::NativeFrozenCapture;

pub(crate) struct CensusReader<R> {
    reader: ActivityReader<R>,
    profile: Option<SourceProfileGuard>,
    original: Option<NativeReadContext>,
}
impl<R: NativeRead> CensusReader<R> {
    pub(crate) fn new(reader: ActivityReader<R>, profile: Option<SourceProfileGuard>) -> Self {
        Self { reader, profile, original: None }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for CensusReader<R> {
    type Frame = ActivityFrame<MssqlActivityPoint>;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<Self::Frame> {
        let frame = capture(&mut self.reader, self.profile.as_ref()).await?;
        self.original = Some(frame.context.clone());
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let original = self.original.as_ref().ok_or_else(crate::read::invalid_data)?;
        if let Some(profile) = &self.profile {
            profile.verify_final(original, self.reader.connection_generation())?;
        }
        Ok(true)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.reader.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}

pub(crate) async fn capture<R: NativeRead>(
    reader: &mut ActivityReader<R>,
    profile: Option<&SourceProfileGuard>,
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

pub(crate) fn redacted_points(records: Vec<ActivityRecord>) -> Vec<MssqlActivityPoint> {
    let mut points: Vec<_> = records.into_iter().map(ActivityRecord::into_redacted_point).collect();
    points.sort_by(|a, b| a.key.cmp(&b.key));
    points
}
