use crate::scan::CapturedScanEvidence as Evidence;
use crate::{LocalCaptureAnalysisKind as Kind, LocalSnapshotAnalysis};
use culprit_core::{Result, local_capture_analysis::MysqlCaptureAnalysis as Analysis, telemetry::DeliveryProblem};

pub(crate) fn group_replication(captured: LocalSnapshotAnalysis, name: &str) -> Result<Evidence> {
    if captured.original().connection() != name || captured.report().kind() != Kind::Mysql(Analysis::GroupReplication) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    Evidence::group_replication(captured.into_read())
}

pub(crate) fn galera(captured: LocalSnapshotAnalysis, name: &str) -> Result<Evidence> {
    if captured.original().connection() != name || captured.report().kind() != Kind::Mysql(Analysis::Galera) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    Evidence::galera(captured.into_read())
}
