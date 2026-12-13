//! A held SQL Server activity capture produces redacted native participants and retains its final profile witness.
use super::ActivityApproval;
use super::ActivityReader;
use crate::{SourceReadMetrics, read::NativeRead};
use culprit_model::Result;
use culprit_mssql_knowledge::activity::MssqlActivityPoint;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::reads::held::census::redacted_points;
use culprit_protocol::{NativeReadContext, SourceShutdown, activity::ActivityFrame};
use culprit_read::NativeFrozenCapture;

pub(crate) struct CensusReader<R> {
    reader: ActivityReader<R>,
    profile: Option<ActivityApproval>,
    original: Option<NativeReadContext>,
}
impl<R: NativeRead> CensusReader<R> {
    pub(crate) fn new(reader: ActivityReader<R>, profile: Option<ActivityApproval>) -> Self {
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
            profile.guard().verify_final(original, self.reader.connection_generation())?;
        }
        Ok(true)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.reader.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.reader.close().await
    }
}

pub(crate) async fn capture<R: NativeRead>(
    reader: &mut ActivityReader<R>,
    profile: Option<&ActivityApproval>,
) -> Result<ActivityFrame<MssqlActivityPoint>> {
    let binding = profile.map(ActivityApproval::binding);
    culprit_mssql_knowledge::activity::reads::held::census::capture(reader, binding.as_ref()).await
}
