//! An explicitly installed local reader supplies fresh canonical originals; live Snapshot statistics stay separate.

use super::*;
use culprit_model::error::Result;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    limits::OperationHandle,
};
use culprit_workspace::LocalCaptureAnalysisKind;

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
    culprit_model::i18n::scope("en", || {
        let mut schema = super::ToolId::LocalCapture.input_schema().as_ref().clone();
        if let Some(Value::Object(properties)) = schema.get_mut("properties") {
            properties.insert(
                "analysis".into(),
                json!({"type": "string", "enum": LocalCaptureAnalysisKind::all().collect::<Vec<_>>()}),
            );
        }
        Tool::new(
            super::ToolId::LocalCapture.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("mcp.local_capture.analyze.snapshot_description")),
            schema,
        )
        .with_title(culprit_model::t!("mcp.local_capture.analyze.title"))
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
        let policy = self.publication_sql(&source, &args.connection)?;
        culprit_workspace::presentation::local_capture::check_analysis_grant(args.analysis, policy)?;
        let masker = source.identity_masker()?;
        let resolved_observation_id = if policy.allows_original() {
            args.observation_id.clone()
        } else {
            let Ok(requested) = culprit_model::RedactionToken::parse(&args.observation_id) else {
                return Err(hidden_connection(&args.connection).into());
            };
            let ids = reader
                .list_scoped_observation_ids(source.local_capture_scope_request(operation.clone()))
                .await
                .map_err(|error| {
                    if culprit_workspace::capture_scope_denied(&error) {
                        hidden_connection(&args.connection)
                    } else {
                        error
                    }
                });
            let ids = self.authorized_result(&source, &args.connection, ids)?;
            check_operation(&operation)?;
            let mut matched: Option<String> = None;
            for id in ids {
                let candidate = masker.mask(culprit_model::SensitiveKind::ObservationId, &id);
                if culprit_model::RedactionToken::parse(&candidate).is_ok_and(|token| token.ct_eq(&requested)) {
                    matched = Some(id);
                }
            }
            let Some(resolved) = matched else {
                return Err(hidden_connection(&args.connection).into());
            };
            resolved
        };
        let result = reader
            .analyze_authorized(source.local_capture_request(
                &resolved_observation_id,
                args.analysis,
                operation.clone(),
            ))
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
        // An installed reader may override analyze_authorized. The host owns the final route check.
        analysis.admit_in(self.roster(), Some(&source.engine()))?;
        check_operation(&operation)?;
        let policy = self.publication_sql(&source, &args.connection)?;
        culprit_workspace::presentation::local_capture::check_analysis_grant(args.analysis, policy)?;
        let masker = source.identity_masker()?;
        let value = culprit_workspace::presentation::local_capture::public_json_with(analysis, policy, &masker)?;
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
