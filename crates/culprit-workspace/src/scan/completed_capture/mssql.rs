use super::*;
use crate::scan::captured::mssql as reads;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Analysis;
use culprit_model::error::Result;

pub(super) fn attachment(kind: Analysis, dataset: Option<SnapshotDataset>) -> Result<Attachment> {
    let dataset = dataset.ok_or_else(unsupported)?;
    let decode: fn(CompletedSnapshot, culprit_model::Engine) -> Result<CapturedScanEvidence> = match kind {
        Analysis::CompletedSpills => {
            |capture, owner| reads::CACHED_RUNTIME.admit(owner, Box::new(capture.into_cached_runtime_read()?))
        }
        Analysis::PoolSettings => {
            |capture, owner| reads::POOL_SETTINGS.admit(owner, Box::new(capture.into_pool_settings_read()?))
        }
        _ => return Err(unsupported()),
    };
    Ok(Attachment::Snapshot { dataset, decode: Box::new(decode) })
}
