//! Bind worker-starvation point answers to the owner's pure interpreter.

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::i18n::Message;
use culprit_model::{Result, locate_error};
use culprit_mssql::request_work::workers::report::{self as owner, WorkerStarvationReport};

pub fn explain(answer: &WorkerStarvationAnswer, point: &MssqlWorkerStarvationPoint) -> Result<WorkerStarvationReport> {
    if !answer.is_valid()
        || !point.is_valid()
        || point.context != answer.result_context
        || point.worker_scope != answer.worker_scope
        || point.observed_at != answer.observed_at
        || crate::telemetry::worker_starvation_evidence(point)? != answer.evidence
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(owner::render(
        answer.result_context.clone(),
        answer.worker_scope.clone(),
        answer.observed_at.clone(),
        answer.source_state,
        answer.evidence.clone(),
        MAX_PRESENTED_WORKER_ACTORS,
    ))
}

pub fn summary(answer: &WorkerStarvationAnswer) -> Message {
    owner::summary(&answer.evidence)
}

pub fn limitations(evidence: &WorkerStarvationEvidence) -> Vec<Message> {
    owner::limitations(evidence, MAX_PRESENTED_WORKER_ACTORS)
}

#[cfg(test)]
mod tests;
