//! Shared MCP response admission. This bounds presentation, independently of original-read limits.
pub(super) use super::registry::OUTPUT_LIMIT as MAX_OUTPUT_BYTES;
use culprit_core::{
    Result,
    serialization::{JsonSizeError, json_size},
    telemetry::DeliveryProblem,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use serde_json::Value;
fn fits(value: &impl Serialize) -> Result<bool> {
    match json_size(value, MAX_OUTPUT_BYTES) {
        Ok(_) => Ok(true),
        Err(JsonSizeError::LimitExceeded) => Ok(false),
        Err(JsonSizeError::Serialization) => Err(DeliveryProblem::Integrity.error()),
    }
}
pub(super) fn presentation_error(problem: DeliveryProblem) -> culprit_core::Error {
    culprit_workspace::RequestOperation::presentation_failed();
    problem.error()
}

pub(super) fn admits(value: &impl Serialize) -> Result<bool> {
    fits(value).inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())
}

pub(super) fn bounded<T: Serialize>(value: T) -> Result<T> {
    if admits(&value)? { Ok(value) } else { Err(presentation_error(DeliveryProblem::Capacity)) }
}

pub(crate) fn reference(identity: impl Serialize) -> Result<String> {
    serde_json::to_vec(&identity)
        .map(|bytes| culprit_core::telemetry::digest(&bytes))
        .map_err(|_| presentation_error(DeliveryProblem::Integrity))
}

pub(crate) fn value(data: impl Serialize) -> Result<Value> {
    wire_value(data).inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())
}

pub(crate) fn wire_value(data: impl Serialize) -> Result<Value> {
    serde_json::to_value(data).map_err(|_| DeliveryProblem::Integrity.error())
}

/// Check the inner JSON before allocating its string, then admit the actual envelope with its second escaping.
pub(crate) fn tool_result(body: &Value, failed: bool) -> Result<CallToolResult> {
    if !fits(body)? {
        return Err(DeliveryProblem::Capacity.error());
    }
    let content =
        vec![ContentBlock::text(serde_json::to_string(body).map_err(|_| DeliveryProblem::Integrity.error())?)];
    let response = if failed { CallToolResult::error(content) } else { CallToolResult::success(content) };
    if fits(&response)? { Ok(response) } else { Err(DeliveryProblem::Capacity.error()) }
}

pub(super) fn bounded_tool_result(value: Value) -> Result<Value> {
    tool_result(&value, false).inspect_err(|_| culprit_workspace::RequestOperation::presentation_failed())?;
    Ok(value)
}
