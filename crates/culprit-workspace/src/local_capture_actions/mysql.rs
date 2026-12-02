use super::*;
use culprit_core::local_capture_analysis::MysqlCaptureAnalysis;

impl Workspace {
    /// Attach independently scoped original Group Replication evidence without a new native read.
    pub async fn scan_with_captured_group_replication(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSnapshotAnalysis,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name
            || captured.report().kind()
                != crate::LocalCaptureAnalysisKind::Mysql(MysqlCaptureAnalysis::GroupReplication)
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::group_replication(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
    /// Attach independently scoped original Group Replication evidence without a new native read.
    pub async fn scan_with_captured_galera(
        &self,
        name: &str,
        options: &SnapshotOptions,
        query_log: Option<&Path>,
        captured: crate::LocalSnapshotAnalysis,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        if captured.original().connection() != name
            || captured.report().kind() != crate::LocalCaptureAnalysisKind::Mysql(MysqlCaptureAnalysis::Galera)
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let evidence = crate::scan::CapturedScanEvidence::galera(captured.into_read())?;
        Box::pin(self.scan_observation(name, options, query_log, Some(evidence), observation))
            .await
            .map(crate::provider_reads::requested_call)
    }
}
