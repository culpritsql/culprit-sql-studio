use super::*;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;

#[derive(Args, Default)]
pub(super) struct CapturedArgs {
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_core::t!("view.numa_nodes.intake"))]
    pub(super) numa_nodes_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_core::t!("view.change_capture.history.intake"))]
    pub(super) cdc_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_core::t!("view.change_capture.history.intake"))]
    pub(super) change_feed_capture: Option<String>,
    #[arg(long,group="captured_original", value_name = "OBSERVATION", requires = "evidence_outbox", help = culprit_core::t!("cli.scan.captured_clerks.observation"))]
    pub(super) memory_clerks_capture: Option<String>,
    #[arg(long,group="captured_original", value_name = "OBSERVATION", requires = "evidence_outbox", help = culprit_core::t!("view.hyperscale_log_components.intake.observation"))]
    pub(super) hyperscale_log_components_capture: Option<String>,
    #[arg(long,group="captured_original", value_name = "OBSERVATION", requires = "evidence_outbox", help = culprit_core::t!("view.tempdb_metadata_memory.intake.observation"))]
    pub(super) tempdb_metadata_memory_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_core::t!("view.pool_settings.intake.observation"))]
    pub(super) pool_settings_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_core::t!("view.mi_resources.intake"))]
    pub(super) managed_instance_resources_capture: Option<String>,
}
impl CapturedArgs {
    pub(super) fn selections(&self) -> impl Iterator<Item = CapturedOriginal<'_>> {
        [
            (self.numa_nodes_capture.as_deref(), MssqlCaptureAnalysis::InstanceResources),
            (self.cdc_capture.as_deref(), MssqlCaptureAnalysis::Cdc),
            (self.change_feed_capture.as_deref(), MssqlCaptureAnalysis::ChangeFeed),
            (self.memory_clerks_capture.as_deref(), MssqlCaptureAnalysis::MemoryClerks),
            (self.hyperscale_log_components_capture.as_deref(), MssqlCaptureAnalysis::HyperscaleLogComponents),
            (self.tempdb_metadata_memory_capture.as_deref(), MssqlCaptureAnalysis::TempdbMetadataMemory),
            (self.pool_settings_capture.as_deref(), MssqlCaptureAnalysis::PoolSettings),
            (self.managed_instance_resources_capture.as_deref(), MssqlCaptureAnalysis::ManagedInstanceResources),
        ]
        .into_iter()
        .filter_map(|(id, kind)| {
            id.map(|observation_id| CapturedOriginal {
                observation_id,
                analysis: LocalCaptureAnalysisKind::Mssql(kind),
            })
        })
    }
}
