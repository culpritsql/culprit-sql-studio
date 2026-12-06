//! Present only canonical task-report context. This transport grants no SQL from the raw task population.
use culprit_core::{TaskSpaceCurrentRequest, TaskSpaceExplanation};
use serde_json::{Value, json};

pub fn entry(entry: &TaskSpaceExplanation) -> Value {
    entry_in(entry, false)
}

pub(crate) fn entry_in(entry: &TaskSpaceExplanation, disclose_client: bool) -> Value {
    let mut value = entry_details_in(entry, disclose_client);
    value["observation_key"] = json!(entry.observation_key);
    value
}

pub(crate) fn entry_details(entry: &TaskSpaceExplanation) -> Value {
    entry_details_in(entry, false)
}

fn entry_details_in(entry: &TaskSpaceExplanation, disclose_client: bool) -> Value {
    json!({
        "task":entry.task, "activity":entry.activity,
        "title":entry.title, "explanation":entry.explanation,
        "investigation":entry.investigation, "verify":entry.verify,
        "current_request":entry.current_request.as_ref().map(|request| current_request_in(request, disclose_client)),
    })
}

pub fn current_request(request: &TaskSpaceCurrentRequest) -> Value {
    current_request_in(request, false)
}

fn current_request_in(request: &TaskSpaceCurrentRequest, disclose_client: bool) -> Value {
    json!({
        "request":request.request,
        "request_check_bounds":{"from":request.observed_from,"until":request.observed_until},
        "statement":crate::presentation::statement::public_json(&request.statement),
        "client":request.client.as_ref().filter(|_| disclose_client),
        "qualification":culprit_core::t!("view.task_space.current_request.qualification"),
    })
}

#[cfg(test)]
mod tests;
