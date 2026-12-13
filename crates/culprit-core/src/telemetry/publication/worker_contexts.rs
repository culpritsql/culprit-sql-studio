//! Public worker facts retain opaque locators, not a second native source authority. The existing canonical
//! recovery reader restores and authenticates whole original rows; public keys never reconstruct a context.

use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::NativeReadContext;
use serde_json::{Value, json};
pub(super) fn project_request(
    input: &mut Value,
    details_pointer: &str,
    question: SourceReadQuestion,
    context: &NativeReadContext,
    focus: &ActivityRequestFocus,
) -> Result<()> {
    let execution = SourceReadExecutionScope::from_context(question, context)?;
    withhold_focus_payloads(input, details_pointer)?;
    let details = input
        .pointer_mut(details_pointer)
        .ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.details"))?;
    *details.get_mut("context").ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.context"))? =
        json!({"key":execution.key()?,"observed_from":context.observed_from,"observed_until":context.observed_until});
    // Public pointers retain one recovery association, not another private request/source authority.
    *details.get_mut("focus").ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.focus"))? =
        json!({"key":focus.key()?,"parent":focus.parent,"original_observed_at":focus.original_observed_at});
    Ok(())
}

/// Removing private request authority also removes its public payload locators. The original record and
/// its complete payload inventory remain intact for authenticated recovery; dangling locators are invalid.
fn withhold_focus_payloads(input: &mut Value, details_pointer: &str) -> Result<()> {
    let private_focus = format!("{details_pointer}/focus");
    let payloads = input
        .pointer_mut("/_projection/payloads")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.payload_inventory"))?;
    let mut public = Vec::with_capacity(payloads.len());
    for payload in std::mem::take(payloads) {
        let pointer = payload
            .get("pointer")
            .and_then(Value::as_str)
            .ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.payload_pointer"))?;
        if pointer != private_focus
            && !pointer.strip_prefix(&private_focus).is_some_and(|suffix| suffix.starts_with('/'))
        {
            public.push(payload);
        }
    }
    *payloads = public;
    Ok(())
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
