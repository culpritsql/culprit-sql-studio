//! Exact original capture authority is recovered once, separately from the current execution route and cost proof.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;

impl EvidencePlanner<'_> {
    pub(super) async fn source_read(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        stage: &SourceReadStage,
    ) -> Planned<Box<DiagnosticFocus>> {
        if episode.source_reads.get_focus(&stage.focus) != Some(stage) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()).into());
        }
        if !episode.source_read_needs_admission(&stage.focus)? {
            return Err(Unasked::NotNow);
        }
        let (source, row) = self.original(outbox, target, &stage.focus.basis).await?;
        let current = binding.source.source_read_context()?;
        let execution = SourceReadExecutionScope::from_context(stage.focus.question, &current)
            .map_err(|_| Unasked::Never(SourceReadExecutionScope::refusal(stage.focus.question, &current)))?;
        match episode.plan_source_read_for_execution(&stage.focus, &source, &row, &execution)? {
            DiagnosticFocusPlan::Ready(focus) => {
                let DiagnosticFocus::SourceRead { focus: source_focus } = focus.as_ref() else {
                    return Err(locate_error!(DeliveryProblem::Integrity.error()).into());
                };
                if self.execution_owners.len() >= MAX_QUESTIONS_PER_PASS {
                    return Err(locate_error!(DeliveryProblem::Capacity.error()).into());
                }
                self.execution_owners.insert(source_focus.key()?, execution);
                Ok(focus)
            }
            plan => writers::ready(plan),
        }
    }
}
