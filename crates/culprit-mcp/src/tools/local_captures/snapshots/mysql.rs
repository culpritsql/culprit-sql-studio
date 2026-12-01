use super::*;
use culprit_core::local_capture_analysis::MysqlSnapshotReport;
pub(super) fn report_value(analysis: &LocalSnapshotAnalysis, report: &MysqlSnapshotReport) -> Result<Value> {
    Ok(match report {
        MysqlSnapshotReport::GroupReplication(report) => group_replication::value(analysis, report),
        MysqlSnapshotReport::Galera(report) => galera::value(analysis, report),
    })
}
