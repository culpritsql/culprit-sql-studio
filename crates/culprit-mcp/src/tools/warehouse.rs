//! Common source-free argument/privacy and cancellation boundaries; the evidence owner validates all selectors.

use super::*;
use crate::WarehouseDelegation;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use tokio_util::sync::CancellationToken;

impl CulpritMcp {
    pub(super) fn warehouse_delegation(&self, tool: &str) -> Result<&WarehouseDelegation> {
        let delegation = self.warehouse.as_deref().ok_or_else(|| unknown_tool(tool))?;
        delegation.check()?;
        Ok(delegation)
    }
}
pub(super) fn arguments<T: serde::de::DeserializeOwned + JsonSchema + 'static>(value: Value) -> ToolResult<T> {
    super::arguments::decode(&value)
}
/// The next page reads the same cutoff as the page before it.
pub(super) fn check_paging(after: bool, as_of: Option<&str>) -> ToolResult<()> {
    if after && as_of.is_none() {
        return Err(super::arguments::wrong("as_of", culprit_model::t!("mcp.error.argument.as_of")));
    }
    Ok(())
}
pub(super) fn check(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
}
// These are input schemas only; deserialization/validation uses the one canonical Core selector/cursor/window.
pub(super) fn resource_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"object","additionalProperties":false,
        "required":["namespace_id","database"],"properties":{
            "namespace_id":{"type":"string","pattern":"^[a-f0-9]{64}$"},
            "database":{"type":"string","pattern":"^[a-f0-9]{64}$"}}})
}
pub(super) fn optional_window_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"anyOf":[{"type":"null"},{"type":"object","additionalProperties":false,
        "required":["from","until"],"properties":{
            "from":{"type":"string","format":"date-time"},
            "until":{"type":"string","format":"date-time"}}}]})
}
