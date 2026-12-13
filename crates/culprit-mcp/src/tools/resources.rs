//! Bounded observed-resource lookup delegates to the same configured evidence reader and cumulative action owner.

use super::warehouse::{arguments, check};
use super::*;
use culprit_model::error::Error;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{PublishedResourceCursor, PublishedResourceRequest, PublishedResourceWindow};
use culprit_read::cancellation::CollectionCancellation;
mod presentation;

pub(crate) const RESOURCES_TOOL: &str = "resources";
// A presentation page tightens the evidence owner's existing 32-row source-free ceiling, without adding work.
const PAGE_ROWS: u32 = 8;
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = cursor_cutoff)]
pub(super) struct ResourcesArgs {
    // UTC acquisition cutoff. Omit on the first page to fix it once; reuse the returned as_of on later pages.
    as_of: Option<String>,
    #[serde(default)]
    #[schemars(schema_with = "super::warehouse::optional_window_schema")]
    window: Option<PublishedResourceWindow>,
    /// Return the opaque next-page token unchanged, with the original as_of cutoff.
    #[schemars(with = "Option<rmcp::model::JsonObject>")]
    after: Option<PublishedResourceCursor>,
    // At most 8 observed resources per presentation page.
    #[schemars(range(min = 1, max = PAGE_ROWS))]
    page_rows: Option<u32>,
}
pub(super) fn definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::Resources.name(),
            format!(
                "{}{DATA_NOTE}",
                culprit_model::t!(
                    "mcp.resources.description",
                    limit = culprit_model::format::count(f64::from(PAGE_ROWS))
                )
            ),
            super::ToolId::Resources.input_schema(),
        )
        .with_title(culprit_model::t!("mcp.resources.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}
impl CulpritMcp {
    pub(super) async fn resources(
        &self,
        value: Value,
        cancellation: Option<CollectionCancellation>,
    ) -> ToolResult<Value> {
        let args: ResourcesArgs = arguments(value)?;
        let page_rows = args.page_rows.unwrap_or(PAGE_ROWS);
        if !(1..=PAGE_ROWS).contains(&page_rows) || args.after.is_some() && args.as_of.is_none() {
            return Err(ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!(
                "mcp.warehouse.invalid_arguments"
            ))));
        }
        let request = PublishedResourceRequest {
            as_of: args.as_of.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
            window: args.window,
            after: args.after,
            page_rows,
        };
        if request.as_of.len() > 64
            || request.window.as_ref().is_some_and(|window| window.from.len() > 64 || window.until.len() > 64)
        {
            return Err(ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!(
                "mcp.warehouse.invalid_arguments"
            ))));
        }
        request.validate().map_err(ToolFailure::InvalidArguments)?;
        let delegation = self.warehouse_delegation(RESOURCES_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        let report = delegation.reader()?.resources(&request, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if report.as_of != request.as_of
            || report.window != request.window
            || report.resources.len() > page_rows as usize
        {
            return Err(DeliveryProblem::Integrity.error().into());
        }
        for resource in &report.resources {
            self.roster().require(&resource.engine)?;
        }
        let value = presentation::value(&report)?;
        check(&cancellation)?;
        delegation.check()?;
        Ok(value)
    }
}
