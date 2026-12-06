//! Compact database-reported context. Callers supply the existing typed relationship; names never establish owners.
use crate::presentation::local_capture::participant_for;
use culprit_core::{
    Result, SessionStatementContext,
    telemetry::{ActivityFrameEvidence, ActivityKey, DeliveryProblem, DiagnosticEvidenceRef, NativeRecordIdentity},
};
use serde_json::{Value, json};

/// The frame already validated every canonical body and receipt. Select the exact original reference, not just
/// a same-key actor in a different capture; this structural selection grants no current ownership.
pub(super) fn referenced_participant(
    frame: &ActivityFrameEvidence<'_>,
    reference: &DiagnosticEvidenceRef,
) -> Result<Value> {
    let NativeRecordIdentity::Activity(key) = &reference.native_key else { return Err(invalid()) };
    let row = frame.row(key).ok_or_else(invalid)?;
    if row.reference != Some(reference) {
        return Err(invalid());
    }
    let mut value = participant_for(
        row.observation,
        &frame.native().at,
        (row.observation.key.request.is_some() && frame.has_session_generation_authority(&key.session))
            .then_some(&row.observation.statement),
        &frame.source().target.engine(),
    );
    value["session_generation_disqualified"] = json!(frame.session_generation_is_disqualified(&key.session));
    Ok(value)
}

/// Only the existing graph's qualified exact Activity key can select a current node's native context.
pub(super) fn graph_participant(
    frame: &ActivityFrameEvidence<'_>,
    key: &ActivityKey,
    statement_context: Option<SessionStatementContext>,
) -> Result<Value> {
    let row = frame.row(key).ok_or_else(invalid)?;
    if !frame.context().has_qualified_local_owner()
        || !frame.has_session_generation_authority(&row.observation.key.session)
    {
        return Err(invalid());
    }
    Ok(participant_for(
        row.observation,
        &frame.native().at,
        (statement_context == Some(SessionStatementContext::CurrentRequest)).then_some(&row.observation.statement),
        &frame.source().target.engine(),
    ))
}

fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
