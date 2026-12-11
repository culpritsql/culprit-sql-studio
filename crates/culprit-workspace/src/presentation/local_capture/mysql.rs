//! Bind the native tagged snapshot to the shared member presentation.
use crate::{LocalSnapshotAnalysis, presentation::mask::IdentityMasker};
use culprit_core::local_capture_analysis::{MysqlCaptureAnalysis, MysqlSnapshotReport};
use culprit_model::disclosure::SqlDisclosure;
use serde_json::Value;

pub(super) fn allows_analysis(kind: MysqlCaptureAnalysis) -> bool {
    match kind {
        MysqlCaptureAnalysis::GroupReplication | MysqlCaptureAnalysis::Galera => true,
    }
}

pub(super) fn snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    report: &MysqlSnapshotReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Value {
    let view = match report {
        MysqlSnapshotReport::GroupReplication(report) => report.public_view(),
        MysqlSnapshotReport::Galera(report) => report.public_view(),
    };
    super::member_snapshot_with(analysis, view, policy, masker)
}
