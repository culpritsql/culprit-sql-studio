//! Common source-free argument/privacy and cancellation boundaries; the evidence owner validates all selectors.

use super::*;
use crate::WarehouseDelegation;
use culprit_model::error::{Error, Result};
use culprit_model::error_detail::CollectionStop;
use culprit_read::cancellation::CollectionCancellation;

impl CulpritMcp {
    pub(super) fn warehouse_delegation(&self, tool: &str) -> Result<&WarehouseDelegation> {
        let delegation = self.warehouse.as_deref().ok_or_else(|| unknown_tool(tool))?;
        delegation.check()?;
        Ok(delegation)
    }
}
pub(super) fn arguments<T: serde::de::DeserializeOwned + JsonSchema + 'static>(value: Value) -> ToolResult<T> {
    super::arguments::decode(&value, || {
        ToolFailure::InvalidArguments(Error::invalid(culprit_model::t!("mcp.warehouse.invalid_arguments")))
    })
}
pub(super) fn check(cancellation: &CollectionCancellation) -> Result<()> {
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
