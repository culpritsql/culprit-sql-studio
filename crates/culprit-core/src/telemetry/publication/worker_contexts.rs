//! Public worker facts retain opaque locators, not a second native source authority. The existing canonical
//! recovery reader restores and authenticates whole original rows; public keys never reconstruct a context.

use crate::telemetry::{ActivityRequestFocus, SourceReadExecutionScope, SourceReadQuestion};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{
    NativeReadContext,
    secondary_recovery::{RecoveryEndpoint, SecondaryRecoveryPoint},
};
use serde_json::json;

pub(super) const FACT_DETAILS: &str = "/record/data/body/data/fact/data";

/// Both endpoint types must authenticate the same request, interval and native evidence before publication.
pub(super) fn project_recovery<Endpoint: RecoveryEndpoint>(
    input: &mut super::PreparedNative,
    point: &SecondaryRecoveryPoint<ActivityRequestFocus, Endpoint>,
) -> Result<()> {
    let window = point
        .verified_window()
        .ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.secondary_recovery"))?;
    project_request(input, SourceReadQuestion::ReadableSecondaryRecovery, window.context(), window.focus())
}

pub(super) fn project_request(
    input: &mut super::PreparedNative,
    question: SourceReadQuestion,
    context: &NativeReadContext,
    focus: &ActivityRequestFocus,
) -> Result<()> {
    let execution = SourceReadExecutionScope::from_context(question, context)?;
    input.payloads.withhold_subtree(&format!("{FACT_DETAILS}/focus"));
    let details = input
        .document
        .pointer_mut(FACT_DETAILS)
        .ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.details"))?;
    *details.get_mut("context").ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.context"))? =
        json!({"key":execution.key()?,"observed_from":context.observed_from,"observed_until":context.observed_until});
    // Public pointers retain one recovery association, not another private request/source authority.
    *details.get_mut("focus").ok_or_else(|| locate_error!(invalid(), "evidence.worker_projection.focus"))? =
        json!({"key":focus.key()?,"parent":focus.parent,"original_observed_at":focus.original_observed_at});
    Ok(())
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
