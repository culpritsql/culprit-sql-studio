//! An explicitly installed local reader supplies fresh canonical originals; live Snapshot statistics stay separate.
use super::*;
use culprit_core::{
    limits::OperationHandle,
    telemetry::{CollectionStop, DeliveryProblem},
};
use culprit_workspace::{LocalCaptureAnalysisKind, LocalCapturedAnalysis, presentation::query_history::Fragment};

mod blocking;
mod context;
mod hyperscale_log_components;
mod incident_history;
mod memory_clerks;
mod pool_settings;
mod replication;
mod session_census;
mod snapshots;
mod wait_counters;

pub(crate) const LOCAL_CAPTURE_TOOL: &str = "analyze_capture";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct LocalCaptureArgs {
    pub(super) connection: String,
    observation_id: String,
    #[schemars(with = "String")]
    analysis: LocalCaptureAnalysisKind,
}

pub(super) fn definition() -> Tool {
    culprit_core::i18n::scope("en", || {
        let mut schema = super::ToolId::LocalCapture.input_schema().as_ref().clone();
        if let Some(Value::Object(properties)) = schema.get_mut("properties") {
            properties.insert(
                "analysis".into(),
                json!({"type": "string", "enum": LocalCaptureAnalysisKind::all().collect::<Vec<_>>()}),
            );
        }
        Tool::new(
            super::ToolId::LocalCapture.name(),
            format!("{}{DATA_NOTE}", culprit_core::t!("mcp.local_capture.analyze.snapshot_description")),
            schema,
        )
        .with_title(culprit_core::t!("mcp.local_capture.analyze.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}

impl CulpritMcp {
    pub(super) async fn analyze_capture(
        &self,
        connections: &AgentConnections,
        input: CallArguments,
        operation: Option<OperationHandle>,
    ) -> ToolResult<Value> {
        let reader = self.local_captures.as_ref().ok_or_else(|| unknown_tool(LOCAL_CAPTURE_TOOL))?;
        let (args, receipt) = input.prepare::<LocalCaptureArgs, _>(Ok)?;
        let operation = operation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check_operation(&operation)?;
        receipt.admit()?;
        let source = self.start_agent_read(connections, &args.connection)?;
        let result = reader
            .analyze_authorized(source.local_capture_request(&args.observation_id, args.analysis, operation.clone()))
            .await
            .map_err(|error| {
                if culprit_workspace::capture_scope_denied(&error) {
                    hidden_connection(&args.connection)
                } else {
                    error
                }
            });
        let analysis = self.authorized_result(&source, &args.connection, result)?;
        if analysis.kind() != args.analysis {
            return Err(DeliveryProblem::InvalidContract.error().into());
        }
        check_operation(&operation)?;
        let value = match analysis {
            LocalCapturedAnalysis::IncidentHistory(analysis) => incident_history::captured(&analysis)?,
            LocalCapturedAnalysis::SourceOverhead(analysis) => json!({
                "source_overhead": culprit_workspace::presentation::waits::wire::source_acquisitions::value(analysis.report()),
                "seal": analysis.original().map(|original| original.seal),
                "local_verification_bytes": analysis.bytes_read(),
            }),
            LocalCapturedAnalysis::RuntimeFragments(analysis) => {
                json!({"runtime_fragments":Fragment::Runtime(analysis.report()).public_json().inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())?,"local_verification_bytes":analysis.bytes_read()})
            }
            LocalCapturedAnalysis::QueryWaitFragments(analysis) => {
                json!({"query_wait_fragments": Fragment::Waits(analysis.report()).public_json().inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())?, "local_verification_bytes": analysis.bytes_read()})
            }
            LocalCapturedAnalysis::Catalog(analysis) => json!({
                "section": culprit_model::presentation::section::public_generic(analysis.section()),
                "original": analysis.original(),
                "collected_from": analysis.collected_from(),
                "collected_until": analysis.collected_until(),
                "local_verification_bytes": analysis.bytes_read(),
            }),
            LocalCapturedAnalysis::Snapshot(analysis) => snapshots::captured(&analysis)?,
            LocalCapturedAnalysis::Blocking(analysis) => blocking::captured(&analysis)?,
            LocalCapturedAnalysis::SessionCensus(analysis) => session_census::captured(&analysis)?,
            LocalCapturedAnalysis::Replication(analysis) => replication::captured(&analysis)?,
            LocalCapturedAnalysis::Mssql(analysis) => mssql::captured(analysis)?,
        };
        let value = super::response::bounded(value)?;
        check_operation(&operation)?;
        self.authorized_result(&source, &args.connection, Ok(value)).map_err(Into::into)
    }
}

pub(crate) fn check_operation(operation: &OperationHandle) -> Result<()> {
    if operation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    if operation.remaining().is_zero() {
        return Err(CollectionStop::TimedOut.error());
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;

mod managed_instance_resources;

mod mssql;
