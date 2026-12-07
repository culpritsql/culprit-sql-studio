//! SQL Server Agent failed-step explanation text and evidence labels.
use culprit_model::t;

use crate::agent_jobs::MssqlAgentHistory;

/// Explanation text and provenance labels for a retained SQL Server Agent failed step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MssqlFailedStepAnnotation {
    pub detail: String,
    pub evidence_label: String,
    pub availability: String,
}

/// Format the retained failed SQL Server Agent step detail and provenance labels.
pub fn annotate_failed_step(history: &MssqlAgentHistory) -> MssqlFailedStepAnnotation {
    let detail = match history.stored_step_name.as_deref().filter(|s| !s.is_empty()) {
        Some(name) => t!("incident.agent.step.named", id = &history.step_id, name = name),
        None => t!("incident.agent.step.unnamed", id = &history.step_id),
    };
    MssqlFailedStepAnnotation {
        detail,
        evidence_label: t!("incident.agent.step.evidence"),
        availability: t!("incident.agent.step.provenance"),
    }
}
