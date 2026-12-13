//! Exact original capture authority is recovered once, separately from the current execution route and cost proof.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

impl EvidencePlanner<'_> {
    pub(super) async fn source_read(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        stage: &SourceReadStage,
    ) -> Result<Option<Box<DiagnosticFocus>>> {
        if episode.source_reads.get_focus(&stage.focus) != Some(stage) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        if !stage.needs_admission() || episode.source_read_context_reuse(&stage.focus).is_some() {
            return Ok(None);
        }
        let Some((source, row)) =
            resolve_optional_evidence(outbox, &target.connection, &stage.focus.basis, self.recovery, self.cancellation)
                .await?
        else {
            return Ok(None);
        };
        let current = SourceReadExecutionScope::context_from_source(&binding.source)?;
        let Ok(execution) = SourceReadExecutionScope::from_context(stage.focus.question, &current) else {
            crate::collector::diagnostics::set_source_read_issue(
                outbox,
                &stage.focus,
                &episode.id,
                DiagnosticAnalysisIssue::MissingNativeIdentity,
            )
            .await?;
            return Ok(None);
        };
        match episode.plan_source_read_for_execution(&stage.focus, &source, &row, &execution)? {
            DiagnosticFocusPlan::Ready(focus) => {
                let DiagnosticFocus::SourceRead { focus: source_focus } = focus.as_ref() else {
                    return Err(locate_error!(DeliveryProblem::Integrity.error()));
                };
                if self.execution_owners.len() >= MAX_QUESTIONS_PER_PASS {
                    return Err(locate_error!(DeliveryProblem::Capacity.error()));
                }
                self.execution_owners.insert(source_focus.key()?, execution);
                Ok(Some(focus))
            }
            DiagnosticFocusPlan::Unavailable(issue) => {
                crate::collector::diagnostics::set_source_read_issue(outbox, &stage.focus, &episode.id, issue).await?;
                Ok(None)
            }
            DiagnosticFocusPlan::NotRequired => Ok(None),
        }
    }
}
