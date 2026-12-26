//! A failed Agent step is evidence for its own outcome only when the
//! original complete history identifies an uninterrupted, unchanged run.
use crate::agent_jobs::{
    AgentObservation, MssqlAgentMetadataRecheck, MssqlAgentObject,
    incidents::{AgentOriginal, FailedAgentStep, failed_agent_run_steps},
};
use culprit_check_kit::own_incidents::CaptureContext;
use culprit_model::{Result, derived_diagnosis::DerivedClaimKind, i18n::MessageValue, message};
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};
use std::collections::BTreeMap;

pub struct FailedSteps<'a>(BTreeMap<usize, FailedAgentStep<'a>>);

impl AgentOriginal<'_> {
    pub fn failed_steps<'a, Row: AgentObservation + 'a>(
        &self,
        read_complete: bool,
        rows: impl Iterator<Item = (usize, &'a Row)>,
    ) -> Option<FailedSteps<'a>> {
        if !read_complete
            || self.metadata.recheck != MssqlAgentMetadataRecheck::Unchanged
            || !self.metadata.available(MssqlAgentObject::History)
        {
            return None;
        }
        let history = rows.filter_map(|(position, row)| Some((position, self.history(row)?)));
        Some(FailedSteps(failed_agent_run_steps(history)))
    }
}

impl CaptureContext for FailedSteps<'_> {
    fn explain(
        &self,
        position: usize,
        answer: &mut IncidentExplanation,
        cite: &dyn Fn(usize) -> Result<DiagnosticEvidenceRef>,
    ) -> Result<()> {
        let Some(step) = self.0.get(&position) else { return Ok(()) };
        let receipt = cite(step.position)?;
        let history = step.history;
        let detail_message = match history.stored_step_name.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => {
                message!("incident.agent.step.named", id = MessageValue::Digits(history.step_id.clone()), name = name)
            }
            None => {
                message!("incident.agent.step.unnamed", id = MessageValue::Digits(history.step_id.clone()))
            }
        };
        answer.claim(DerivedClaimKind::Observed, detail_message);
        answer.cite(receipt, message!("incident.agent.step.evidence"), message!("incident.agent.step.provenance"));
        Ok(())
    }
}
