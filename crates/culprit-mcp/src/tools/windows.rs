//! Same delegated archive action as incidents/resources; no native connection, rule or alternate reader.

use super::{
    warehouse::{arguments, check},
    *,
};
use culprit_model::error::Error;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{
    PublishedResourceCursor, PublishedResourceSelector, PublishedResourceWindow, WarehouseWindowQuery,
    WarehouseWindowView,
};
use culprit_read::cancellation::CollectionCancellation;
mod presentation;
pub(crate) const WINDOW_TOOL: &str = "window";
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
enum View {
    PublishedAnswers,
    CompatibleWorkload,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = window_paging)]
pub(super) struct WindowArgs {
    #[schemars(schema_with = "super::warehouse::resource_schema")]
    resource: PublishedResourceSelector,
    from: String,
    until: String,
    as_of: Option<String>,
    view: Option<View>,
    #[schemars(range(min = 1, max = culprit_protocol::MAX_WAREHOUSE_WINDOW_PAGE_ROWS))]
    page_rows: Option<u32>,
    /// Return the opaque next-page token unchanged, with the original as_of cutoff.
    #[schemars(with = "Option<rmcp::model::JsonObject>")]
    after: Option<PublishedResourceCursor>,
}
fn window_paging(schema: &mut schemars::Schema) {
    cursor_cutoff(schema);
    schema.insert(
        "then".into(),
        json!({"allOf":[non_null("as_of"),{"properties":{"view":{"not":{"const":"compatible-workload"}}}}]}),
    );
}

pub(super) fn definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::Window.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("mcp.window.description")),
            super::ToolId::Window.input_schema(),
        )
        .with_title(culprit_model::t!("mcp.window.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}
impl CulpritMcp {
    pub(super) async fn warehouse_window(
        &self,
        value: Value,
        cancellation: Option<CollectionCancellation>,
    ) -> ToolResult<Value> {
        let args: WindowArgs = arguments(value)?;
        if args.after.is_some() && args.as_of.is_none() {
            return Err(ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!(
                "mcp.warehouse.invalid_arguments"
            ))));
        }
        let request = WarehouseWindowQuery {
            resource: args.resource,
            window: PublishedResourceWindow { from: args.from, until: args.until },
            as_of: args.as_of.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
            view: match args.view.unwrap_or(View::PublishedAnswers) {
                View::PublishedAnswers => WarehouseWindowView::PublishedAnswers,
                View::CompatibleWorkload => WarehouseWindowView::CompatibleWorkload,
            },
            page_rows: args.page_rows.unwrap_or(culprit_protocol::DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS),
            after: args.after,
        };
        request.validate().map_err(ToolFailure::InvalidArguments)?;
        let delegation = self.warehouse_delegation(WINDOW_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        let report = delegation.reader()?.window(&request, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if report.request != request
            || report.published.len() > request.page_rows as usize
                && request.view == WarehouseWindowView::PublishedAnswers
            || report.incidents.database != request.resource.database
        {
            return Err(DeliveryProblem::DestinationChanged.error().into());
        }
        culprit_workspace::admit_window_reply(self.roster(), &report, &request.resource.database)?;
        let value = presentation::value(&report, self.roster())?;
        check(&cancellation)?;
        delegation.check()?;
        Ok(value)
    }
}
#[cfg(test)]
mod tests;
