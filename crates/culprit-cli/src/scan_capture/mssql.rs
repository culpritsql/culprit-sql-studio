use super::*;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;
use culprit_workspace::MssqlCapturedAnalysis;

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
                attach: captured_action,
            })
        })
    }
}
pub(super) fn captured_action<'a>(
    workspace: &'a Workspace,
    args: &'a crate::ScanArgs,
    options: &'a culprit_core::SnapshotOptions,
    captured: LocalCapturedAnalysis,
    observation: culprit_core::ProviderOperationObservation,
) -> ScanTask<'a> {
    match captured {
        LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::ManagedInstanceResources(captured)) => {
            boxed_report(workspace.scan_with_captured_managed_instance_resources(
                &args.connection,
                options,
                args.query_log.as_deref(),
                *captured,
                observation,
            ))
        }
        LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::MemoryClerks(captured)) => {
            boxed_report(workspace.scan_with_captured_memory_clerks(
                &args.connection,
                options,
                args.query_log.as_deref(),
                captured,
                observation,
            ))
        }
        LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::HyperscaleLogComponents(captured)) => {
            boxed_report(workspace.scan_with_captured_hyperscale_log_components(
                &args.connection,
                options,
                args.query_log.as_deref(),
                captured,
                observation,
            ))
        }
        LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::PoolSettings(captured)) => {
            boxed_report(workspace.scan_with_captured_pool_settings(
                &args.connection,
                options,
                args.query_log.as_deref(),
                *captured,
                observation,
            ))
        }
        LocalCapturedAnalysis::Snapshot(captured)
            if captured.report().kind() == LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::InstanceResources) =>
        {
            boxed_report(workspace.scan_with_captured_numa_nodes(
                &args.connection,
                options,
                args.query_log.as_deref(),
                captured,
                observation,
            ))
        }
        LocalCapturedAnalysis::Snapshot(captured)
            if matches!(
                captured.report().kind(),
                LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::Cdc)
                    | LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::ChangeFeed)
            ) =>
        {
            boxed_report(workspace.scan_with_captured_change_history(
                &args.connection,
                options,
                args.query_log.as_deref(),
                captured,
                observation,
            ))
        }
        LocalCapturedAnalysis::Snapshot(captured)
            if captured.report().kind()
                == LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::TempdbMetadataMemory) =>
        {
            boxed_report(workspace.scan_with_captured_tempdb_metadata_memory(
                &args.connection,
                options,
                args.query_log.as_deref(),
                captured,
                observation,
            ))
        }
        _ => Box::pin(std::future::ready(Err(DeliveryProblem::InvalidContract.error()))),
    }
}
