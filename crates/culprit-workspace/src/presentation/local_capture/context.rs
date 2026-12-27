//! Compact database-reported context. Callers supply the existing typed relationship; names never establish owners.
use culprit_check_kit::presentation::participant::participant_for_with;
use culprit_core::telemetry::ActivityFrameEvidence;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{ActivityKey, error::Result, error_detail::DeliveryProblem};
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, SessionStatementContext};
use serde_json::{Value, json};

/// The frame already validated every canonical body and receipt. Select the exact original reference, not just
/// a same-key actor in a different capture; this structural selection grants no current ownership.
#[cfg(test)]
pub(super) fn referenced_participant(
    frame: &ActivityFrameEvidence<'_>,
    reference: &DiagnosticEvidenceRef,
) -> Result<Value> {
    referenced_participant_with(frame, reference, None)
}

pub(super) fn referenced_participant_with(
    frame: &ActivityFrameEvidence<'_>,
    reference: &DiagnosticEvidenceRef,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let NativeRecordIdentity::Activity(key) = &reference.native_key else { return Err(invalid()) };
    let row = frame.row(key).ok_or_else(invalid)?;
    if row.reference != Some(reference) {
        return Err(invalid());
    }
    let mut value = participant_for_with(
        row.observation,
        &frame.native().at,
        (row.observation.key.request.is_some() && frame.has_session_generation_authority(&key.session))
            .then_some(&row.observation.statement),
        &frame.source().target.engine(),
        policy,
    );
    value["session_generation_disqualified"] = json!(frame.session_generation_is_disqualified(&key.session));
    Ok(value)
}

/// Only the existing graph's qualified exact Activity key can select a current node's native context.
#[cfg(test)]
pub(super) fn graph_participant(
    frame: &ActivityFrameEvidence<'_>,
    key: &ActivityKey,
    statement_context: Option<SessionStatementContext>,
) -> Result<Value> {
    graph_participant_with(frame, key, statement_context, None)
}

pub(super) fn graph_participant_with(
    frame: &ActivityFrameEvidence<'_>,
    key: &ActivityKey,
    statement_context: Option<SessionStatementContext>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let row = frame.row(key).ok_or_else(invalid)?;
    if !frame.context().has_qualified_local_owner()
        || !frame.has_session_generation_authority(&row.observation.key.session)
    {
        return Err(invalid());
    }
    Ok(participant_for_with(
        row.observation,
        &frame.native().at,
        (statement_context == Some(SessionStatementContext::CurrentRequest)).then_some(&row.observation.statement),
        &frame.source().target.engine(),
        policy,
    ))
}

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
