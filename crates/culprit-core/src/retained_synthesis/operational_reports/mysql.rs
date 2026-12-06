use super::{CapturedOperationalRead, LocalSnapshotReport, Result};
use crate::local_capture_analysis::MysqlCaptureAnalysis;
use crate::local_capture_analysis::MysqlSnapshotReport;

impl MysqlCaptureAnalysis {
    pub(super) fn explain_retained_read(self, read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
        match self {
            MysqlCaptureAnalysis::Galera => Ok(LocalSnapshotReport::Mysql(MysqlSnapshotReport::Galera(Box::new(
                culprit_core::analysis::galera::explain_captured(read)?,
            )))),
            MysqlCaptureAnalysis::GroupReplication => {
                Ok(LocalSnapshotReport::Mysql(MysqlSnapshotReport::GroupReplication(Box::new(
                    culprit_core::analysis::group_replication::explain_captured(read)?,
                ))))
            }
        }
    }
}
