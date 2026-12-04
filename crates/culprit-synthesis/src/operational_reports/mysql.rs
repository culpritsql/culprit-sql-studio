use super::*;
use culprit_core::local_capture_analysis::MysqlCaptureAnalysis;
use culprit_core::local_capture_analysis::MysqlSnapshotReport;
pub(super) fn explain(kind: MysqlCaptureAnalysis, read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    match kind {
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
