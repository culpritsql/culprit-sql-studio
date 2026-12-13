//! Delegated archive detail; typed continuations preserve full SHA and never turn a slice into a whole plan.
use super::{
    warehouse::{arguments, check},
    *,
};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS, WarehouseArtifactQuery, WarehouseArtifactTextRead};
use culprit_read::cancellation::CollectionCancellation;
pub(crate) const ARTIFACTS_TOOL: &str = "artifacts";
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ArtifactArgs {
    #[schemars(schema_with = "super::warehouse::resource_schema")]
    resource: culprit_protocol::PublishedResourceSelector,
    /// Return the opaque evidence references from the selected incident query, finding or change unchanged.
    #[schemars(with = "Vec<rmcp::model::JsonObject>", length(min = 1, max = culprit_protocol::MAX_WAREHOUSE_ARTIFACT_REFERENCES))]
    references: Vec<culprit_protocol::DiagnosticEvidenceRef>,
    /// Explicit authorization to read whole immutable native recovery bodies, even when returning one chunk.
    full_payloads: bool,
    expected_sql_sha256: Option<String>,
    /// Return the opaque inventory or chunk continuation unchanged.
    #[schemars(with = "Option<rmcp::model::JsonObject>")]
    continuation: Option<culprit_protocol::WarehouseArtifactTextCursor>,
}
pub(super) fn definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::Artifacts.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("mcp.artifact.description")),
            super::ToolId::Artifacts.input_schema(),
        )
        .with_title(culprit_model::t!("mcp.artifact.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}
impl CulpritMcp {
    pub(super) async fn warehouse_artifacts(
        &self,
        value: Value,
        cancellation: Option<CollectionCancellation>,
    ) -> ToolResult<Value> {
        let args: ArtifactArgs = arguments(value)?;
        let request = WarehouseArtifactQuery {
            resource: args.resource,
            references: args.references,
            full_payloads: args.full_payloads,
            expected_sql_sha256: args.expected_sql_sha256,
            text: match args.continuation {
                Some(cursor) => WarehouseArtifactTextRead::Chunk { cursor },
                None => WarehouseArtifactTextRead::Inventory { chunk_chars: MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS },
            },
        };
        request.validate().map_err(ToolFailure::InvalidArguments)?;
        let delegation = self.warehouse_delegation(ARTIFACTS_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        let report = delegation.reader()?.artifacts(&request, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if report.query != request {
            return Err(DeliveryProblem::DestinationChanged.error().into());
        }
        // Do not trim a chunk, lie about its end, parse it as a plan, or refill one action to fill a response.
        for record in &report.records {
            for artifact in &record.artifacts {
                let valid = artifact.plan.is_none()
                    && matches!(
                        (&request.text, &artifact.payload),
                        (
                            WarehouseArtifactTextRead::Inventory { .. },
                            culprit_protocol::WarehouseArtifactText::Metadata { .. },
                        ) | (
                            WarehouseArtifactTextRead::Inventory { .. },
                            culprit_protocol::WarehouseArtifactText::Complete {
                                payload: culprit_model::plan::DefinitionPayload::Unavailable { .. },
                            },
                        ) | (
                            WarehouseArtifactTextRead::Chunk { .. },
                            culprit_protocol::WarehouseArtifactText::Chunk { .. },
                        )
                    );
                if !valid {
                    return Err(DeliveryProblem::Integrity.error().into());
                }
            }
        }
        if !super::response::admits(&report)? {
            return Err(super::response::presentation_error(DeliveryProblem::Capacity).into());
        }
        for record in &report.records {
            self.roster().require(&record.engine)?;
        }
        let output = super::response::value(report)?;
        let output = super::response::bounded_tool_result(output)?;
        check(&cancellation)?;
        delegation.check()?;
        Ok(output)
    }
}
#[cfg(test)]
mod tests;
