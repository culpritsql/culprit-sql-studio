use super::*;
use culprit_core::local_capture_analysis::MysqlCaptureAnalysis as Analysis;
use culprit_model::error::Result;
pub(super) fn attachment(kind: Analysis, dataset: Option<SnapshotDataset>) -> Result<Attachment> {
    let dataset = dataset.ok_or_else(unsupported)?;
    let decode: fn(CompletedSnapshot, culprit_model::ResolvedEngine) -> Result<CapturedScanEvidence> = match kind {
        Analysis::GroupReplication => {
            |captured, _| CapturedScanEvidence::group_replication(Box::new(captured.into_operational_read()?))
        }
        Analysis::Galera => |captured, _| CapturedScanEvidence::galera(Box::new(captured.into_operational_read()?)),
    };
    Ok(Attachment::Snapshot { dataset, decode })
}
