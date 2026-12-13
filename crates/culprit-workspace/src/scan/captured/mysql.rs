use crate::scan::CapturedScanEvidence as Evidence;
use crate::{LocalCaptureAnalysisKind as Kind, LocalCapturedAnalysis, ScanAttachment};
use culprit_core::local_capture_analysis::MysqlCaptureAnalysis as Analysis;
use culprit_model::{ResolvedEngine, error::Result, error_detail::DeliveryProblem};

impl ScanAttachment {
    pub const GROUP_REPLICATION: Self = Self::new(Kind::Mysql(Analysis::GroupReplication), capture_scan_evidence);
    pub const GALERA: Self = Self::new(Kind::Mysql(Analysis::Galera), capture_scan_evidence);
}

fn capture_scan_evidence(captured: LocalCapturedAnalysis, _: ResolvedEngine) -> Result<Evidence> {
    let LocalCapturedAnalysis::Snapshot(snapshot) = captured else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    match snapshot.report().kind() {
        Kind::Mysql(Analysis::GroupReplication) => Evidence::group_replication(snapshot.into_read()),
        Kind::Mysql(Analysis::Galera) => Evidence::galera(snapshot.into_read()),
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}
