//! Bind the native tagged snapshot to the shared member presentation.
use crate::LocalSnapshotAnalysis;
use culprit_core::local_capture_analysis::MysqlSnapshotReport;
use serde_json::Value;

pub(super) fn snapshot(analysis: &LocalSnapshotAnalysis, report: &MysqlSnapshotReport) -> Value {
    let view = match report {
        MysqlSnapshotReport::GroupReplication(report) => report.public_view(),
        MysqlSnapshotReport::Galera(report) => report.public_view(),
    };
    super::member_snapshot(analysis, view)
}
