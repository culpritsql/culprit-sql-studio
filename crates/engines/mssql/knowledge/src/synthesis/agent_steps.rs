//! SQL Server Agent failed-step explanation text and evidence labels.
use culprit_model::{i18n::MessageValue, t};

use crate::agent_jobs::MssqlAgentHistory;

/// Explanation text and provenance labels for a retained SQL Server Agent failed step.
#[derive(Clone, Debug, PartialEq)]
pub struct MssqlFailedStepAnnotation {
    pub detail: String,
    pub detail_message: culprit_model::i18n::Message,
    pub evidence_label: String,
    pub availability: String,
}

/// Format the retained failed SQL Server Agent step detail and provenance labels.
pub fn annotate_failed_step(history: &MssqlAgentHistory) -> MssqlFailedStepAnnotation {
    let detail_message = match history.stored_step_name.as_deref().filter(|s| !s.is_empty()) {
        Some(name) => culprit_model::message!(
            "incident.agent.step.named",
            id = MessageValue::Digits(history.step_id.clone()),
            name = name
        ),
        None => {
            culprit_model::message!("incident.agent.step.unnamed", id = MessageValue::Digits(history.step_id.clone()))
        }
    };
    let detail = detail_message.render();
    MssqlFailedStepAnnotation {
        detail,
        detail_message,
        evidence_label: t!("incident.agent.step.evidence"),
        availability: t!("incident.agent.step.provenance"),
    }
}
