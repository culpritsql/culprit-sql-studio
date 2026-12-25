//! Present only canonical task-report context. This transport grants no SQL from the raw task population.
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{hide_secrets, without_secrets};
use culprit_mssql_portable::reports::task_space::{TaskSpaceCurrentRequest, TaskSpaceExplanation};
use serde_json::{Value, json};

use crate::presentation::mask::shown_client;
use crate::presentation::statement;
use culprit_check_kit::presentation::activity::mask_activity_key;

pub fn entry(entry: &TaskSpaceExplanation, policy: SqlDisclosure) -> Value {
    entry_in(entry, policy)
}

pub(crate) fn entry_in(entry: &TaskSpaceExplanation, policy: SqlDisclosure) -> Value {
    let mut task = entry.task.clone();
    if !policy.allows_original() {
        hide_secrets([&mut task.session_id]);
        hide_secrets([&mut task.request_id]);
    }
    json!({
        "observation_key": without_secrets(&entry.observation_key).into_owned(),
        "task": task, "activity": entry.activity,
        "title": entry.title, "explanation": entry.explanation,
        "investigation": entry.investigation, "verify": entry.verify,
        "current_request": entry.current_request.as_ref().map(|request| current_request_in(request, policy)),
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
    current_request_in(request, policy)
}

fn local_current_request(request: &TaskSpaceCurrentRequest) -> Value {
    json!({
        "request":request.request,
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":statement::public_json(&request.statement),
        "client":Value::Null,
        "qualification":culprit_model::t!("view.task_space.current_request.qualification"),
    })
}

fn current_request_in(request: &TaskSpaceCurrentRequest, policy: SqlDisclosure) -> Value {
    json!({
        "request":mask_activity_key(&request.request),
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":statement::public_json_with(&request.statement, policy),
        "client":shown_client(request.client.as_ref()),
        "qualification":culprit_model::t!("view.task_space.current_request.qualification"),
    })
}

#[cfg(test)]
mod tests;
