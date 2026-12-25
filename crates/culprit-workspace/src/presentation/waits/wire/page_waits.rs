//! The shared report owns original-frame admission; this transport presents only its recorded context.
use crate::reports::mssql::{PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest};
use culprit_model::{
    ActivityKey,
    plan::{ActivityClient, DefinitionPayload},
    request_code::RequestCode,
};
use culprit_model::{disclosure::SqlDisclosure, redact::redact_native_identity};
use culprit_model::{hide_secrets, without_secrets};
use serde_json::{Value, json};

use crate::presentation::mask::shown_client;
use crate::presentation::statement::{code_json, public_json_with as statement_json};
use culprit_check_kit::presentation::activity::mask_activity_key;

pub(super) fn recorded_incident(incident: &PageWaitRecordedIncident, policy: SqlDisclosure) -> Value {
    let what = (&incident.sql, incident.code.as_ref());
    let mut context =
        recorded_context(&incident.observed_at, &incident.request, what, incident.client.as_ref(), policy);
    context["qualification"] = json!(culprit_model::t!("view.page_waits.recorded.qualification"));
    let mut resource = incident.resource.clone();
    redact_native_identity(&mut resource.native);
    context["resource"] = json!(resource);
    context
}

pub(super) fn entry(entry: &PageWaitExplanation, policy: SqlDisclosure) -> Value {
    let mut resource = entry.resource.clone();
    redact_native_identity(&mut resource.native);
    let mut blocking = entry.blocking.clone();
    if !policy.allows_original() {
        blocking.basis = None;
        for context in &mut blocking.contexts {
            context.reference.evidence = None;
        }
    }
    let mut value = json!({
        "observation_key": without_secrets(&entry.observation_key).into_owned(),
        "request_key": mask_activity_key(&entry.request_key),
        "resource": resource,
        "blocking": blocking,
        "title": entry.title,
        "explanation": entry.explanation,
        "investigation": entry.investigation,
        "verify": entry.verify,
        "recorded_request": entry.recorded_request.as_ref().map(|request| recorded_request(request, policy)),
    });
    if let Some(task) = &entry.task {
        let mut task = task.clone();
        if !policy.allows_original() {
            hide_secrets([&mut task.task_address]);
        }
        value["task"] = json!(task);
    }
    value
}

fn recorded_request(request: &PageWaitRecordedRequest, policy: SqlDisclosure) -> Value {
    let what = (&request.sql, request.code.as_ref());
    let mut context = recorded_context(&request.observed_at, &request.request, what, request.client.as_ref(), policy);
    context["qualification"] = json!(culprit_model::t!("view.page_waits.recorded_request.qualification"));
    context
}

fn recorded_context(
    at: &str,
    request: &ActivityKey,
    (sql, code): (&DefinitionPayload, Option<&RequestCode>),
    client: Option<&ActivityClient>,
    policy: SqlDisclosure,
) -> Value {
    json!({
        "historical_context":true, "observed_at":at, "request":mask_activity_key(request),
        "statement":statement_json(sql, policy), "client":shown_client(client),
        "code":code.map(|code| code_json(code, Some(policy))),
    })
}

#[cfg(test)]
mod tests;
