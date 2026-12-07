//! The shared report owns original-frame admission; this transport presents only its recorded context.
use culprit_core::telemetry::{ActivityClient, ActivityKey, DefinitionPayload};
use culprit_core::{PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, mask_activity_key, mask_native_identity};

fn statement_json(sql: &DefinitionPayload, policy: SqlDisclosure) -> Value {
    if policy.allows_original() {
        return crate::presentation::statement::public_json(sql);
    }
    match sql {
        DefinitionPayload::Available { text, .. } => {
            let redacted = DefinitionPayload::from_redacted_text(policy.sql(text).into_owned());
            crate::presentation::statement::public_json(&redacted)
        }
        DefinitionPayload::Unavailable { .. } => crate::presentation::statement::public_json(sql),
    }
}

pub(super) fn recorded_incident(
    incident: &PageWaitRecordedIncident,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    let mut context = recorded_context(
        &incident.observed_at,
        &incident.request,
        &incident.sql,
        incident.client.as_ref(),
        policy,
        masker,
    );
    context["qualification"] = json!(culprit_core::t!("view.page_waits.recorded.qualification"));
    let mut resource = incident.resource.clone();
    resource.native = mask_native_identity(&resource.native, SensitiveKind::NativeIdentity, policy, masker);
    context["resource"] = json!(resource);
    context
}

pub(super) fn entry(entry: &PageWaitExplanation, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let mut resource = entry.resource.clone();
    resource.native = mask_native_identity(&resource.native, SensitiveKind::NativeIdentity, policy, masker);
    let mut blocking = entry.blocking.clone();
    if !policy.allows_original() {
        blocking.basis = None;
        for context in &mut blocking.contexts {
            context.reference.evidence = None;
        }
    }
    let mut value = json!({
        "observation_key": masker.mask_if(policy, SensitiveKind::ObservationId, &entry.observation_key),
        "request_key": mask_activity_key(&entry.request_key, policy, masker),
        "resource": resource,
        "blocking": blocking,
        "title": entry.title,
        "explanation": entry.explanation,
        "investigation": entry.investigation,
        "verify": entry.verify,
        "recorded_request": entry.recorded_request.as_ref().map(|request| recorded_request(request, policy, masker)),
    });
    if let Some(task) = &entry.task {
        let mut task = task.clone();
        if !policy.allows_original() {
            task.task_address = masker.mask(SensitiveKind::NativeIdentity, &task.task_address);
        }
        value["task"] = json!(task);
    }
    value
}

fn recorded_request(request: &PageWaitRecordedRequest, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let mut context =
        recorded_context(&request.observed_at, &request.request, &request.sql, request.client.as_ref(), policy, masker);
    context["qualification"] = json!(culprit_core::t!("view.page_waits.recorded_request.qualification"));
    context
}

fn recorded_context(
    at: &str,
    request: &ActivityKey,
    sql: &DefinitionPayload,
    client: Option<&ActivityClient>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Value {
    json!({
        "historical_context":true, "observed_at":at, "request":mask_activity_key(request, policy, masker),
        "statement":statement_json(sql, policy), "client":client.filter(|_| policy.allows_original()),
    })
}

#[cfg(test)]
mod tests;
