use super::*;
use crate::scan::captured::mysql::{GALERA, GROUP_REPLICATION};
use culprit_core::local_capture_analysis::MysqlCaptureAnalysis as Analysis;
use culprit_model::error::Result;

pub(super) fn attachment(kind: Analysis, dataset: Option<SnapshotDataset>) -> Result<Attachment> {
    let dataset = dataset.ok_or_else(unsupported)?;
    let decode: fn(CompletedSnapshot, culprit_model::Engine) -> Result<CapturedScanEvidence> = match kind {
        Analysis::GroupReplication => |capture, owner| GROUP_REPLICATION.completed(capture, owner),
        Analysis::Galera => |capture, owner| GALERA.completed(capture, owner),
    };
    Ok(Attachment::Snapshot { dataset, decode: Box::new(decode) })
}
