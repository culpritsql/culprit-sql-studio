//! Present only canonical task-report context. This transport grants no SQL from the raw task population.
use culprit_core::{TaskSpaceCurrentRequest, TaskSpaceExplanation, telemetry::DefinitionPayload};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, mask_activity_key};

fn statement_json(sql: &DefinitionPayload, policy: Option<SqlDisclosure>) -> Value {
    match (sql, policy) {
        (DefinitionPayload::Available { text, .. }, Some(policy)) if !policy.allows_original() => {
            let redacted = DefinitionPayload::from_redacted_text(policy.sql(text).into_owned());
            crate::presentation::statement::public_json(&redacted)
        }
        _ => crate::presentation::statement::public_json(sql),
    }
}

pub fn entry(entry: &TaskSpaceExplanation, policy: SqlDisclosure) -> Value {
    entry_in(entry, policy, &IdentityMasker::unstamped())
}

pub(crate) fn entry_in(entry: &TaskSpaceExplanation, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let mut task = entry.task.clone();
    if !policy.allows_original() {
        task.session_id = masker.mask(SensitiveKind::SessionId, &task.session_id);
        task.request_id = masker.mask(SensitiveKind::NativeIdentity, &task.request_id);
    }
    json!({
        "observation_key": masker.mask_if(policy, SensitiveKind::ObservationId, &entry.observation_key),
        "task": task, "activity": entry.activity,
        "title": entry.title, "explanation": entry.explanation,
        "investigation": entry.investigation, "verify": entry.verify,
        "current_request": entry.current_request.as_ref().map(|request| current_request_in(request, policy, masker)),
    })
}

pub(crate) fn entry_details(entry: &TaskSpaceExplanation) -> Value {
    json!({
        "task":entry.task, "activity":entry.activity,
        "title":entry.title, "explanation":entry.explanation,
        "investigation":entry.investigation, "verify":entry.verify,
        "current_request":entry.current_request.as_ref().map(local_current_request),
    })
}

pub fn current_request(request: &TaskSpaceCurrentRequest, policy: SqlDisclosure) -> Value {
    current_request_in(request, policy, &IdentityMasker::unstamped())
}

fn local_current_request(request: &TaskSpaceCurrentRequest) -> Value {
    json!({
        "request":request.request,
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":statement_json(&request.statement, None),
        "client":Value::Null,
        "qualification":culprit_core::t!("view.task_space.current_request.qualification"),
    })
}

fn current_request_in(request: &TaskSpaceCurrentRequest, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    json!({
        "request":mask_activity_key(&request.request, policy, masker),
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":statement_json(&request.statement, Some(policy)),
        "client":request.client.as_ref().filter(|_| policy.allows_original()),
        "qualification":culprit_core::t!("view.task_space.current_request.qualification"),
    })
}

#[cfg(test)]
mod tests;
