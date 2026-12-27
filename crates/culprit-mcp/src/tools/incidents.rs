//! An explicitly delegated archive selector serves incident lookup; no saved native connection is consulted.

use super::warehouse::{arguments, check};
use super::*;
use culprit_evidence::reader_contract::IncidentTime;
use culprit_model::error::Error;
use culprit_model::{error_detail::DeliveryProblem, time::ObservationBounds};
use culprit_protocol::PublishedResourceSelector;
use tokio_util::sync::CancellationToken;
pub(super) mod presentation;

pub(crate) const INCIDENT_TOOL: &str = "incident";
const MAX_AROUND_BYTES: usize = 64;
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct IncidentArgs {
    // Copy the selector of an observed resource returned by resources. Do not construct native connection data.
    #[schemars(schema_with = "super::warehouse::resource_schema")]
    resource: PublishedResourceSelector,
    // An RFC3339 time around which the archive reader selects candidate original incidents.
    around: String,
}
pub(super) fn definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::Incident.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("mcp.incident.description")),
            super::ToolId::Incident.input_schema(),
        )
        .with_title(culprit_model::t!("mcp.incident.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}
impl CulpritMcp {
    pub(super) async fn incident(
        &self,
        value: Value,
        cancellation: Option<CancellationToken>,
    ) -> ToolResult<Disclosed<Value>> {
        let args: IncidentArgs = arguments(value)?;
        args.resource.validate().map_err(ToolFailure::InvalidArguments)?;
        if args.around.len() > MAX_AROUND_BYTES || ObservationBounds::new(&args.around, &args.around).is_none() {
            return Err(ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!(
                "mcp.incident.around_invalid"
            ))));
        }
        let delegation = self.warehouse_delegation(INCIDENT_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        let report =
            delegation.reader()?.incident(&args.resource, IncidentTime::Around(&args.around), &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if report.database != args.resource.database {
            return Err(DeliveryProblem::DestinationChanged.error().into());
        }
        self.roster().admit_value(&report).map_err(Error::from)?;
        let value = Disclosed::from_archive(delegation, self.roster(), || presentation::value(&report))?;
        check(&cancellation)?;
        Ok(value)
    }
}
#[cfg(test)]
pub(in crate::tools) mod tests;
