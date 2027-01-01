//! One authenticated result retains bounded original rows only for closed answer families.

use super::*;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::source_read::ReadQuestion;

impl CaptureStore {
    /// Exact saved-lineage lookup only. The caller still authenticates canonical result bytes and consumption
    /// before settling a lost Fleet acknowledgement; no current checkpoint/actor can replace this association.
    pub(super) fn consumed_source_read_result(
        &self,
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<Option<DiagnosticCaptureRef>> {
        if !intent.is_valid() || !matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) {
            return Err(locate_error!(integrity()));
        }
        let lineage = DiagnosticInvestigationLineage::from_intent(intent)?;
        let encoded = encode_investigation(Some(&lineage))?.ok_or_else(|| locate_error!(integrity()))?;
        let rows =
            self.journal.with_conn(|conn| stored::consumed_parents(conn, DIAGNOSTIC_CONTROLLER_VERSION, &encoded))?;
        match rows.as_slice() {
            [] => Ok(None),
            [parent] => {
                let parent: DiagnosticCaptureRef = decode(parent)?;
                if !parent.is_valid() {
                    return Err(locate_error!(integrity()));
                }
                Ok(Some(parent))
            }
            _ => Err(locate_error!(integrity())),
        }
    }

    pub(super) fn validate_source_read_capture(
        &self,
        event: &DiagnosticInvestigationEvent,
        input: &DiagnosticInput,
    ) -> Judged<CollectionDescription> {
        let DiagnosticInvestigationOutcome::Captured { capture, .. } = &event.outcome else {
            return Err(rule_broken!());
        };
        // The private input was constructed by the same canonical local verifier, or by authenticated
        // committed-range recovery. It attests a capture, not that history rows have been materialized here.
        if !event.is_valid()
            || input.parent != *capture
            || !source_read_retains_rows(&input.source, input.investigation.as_ref())? && !input.rows.is_empty()
            || !input.source.observation.is_source_read_result()
            || !event.intent.matches_result_source(&input.source)
            || input
                .investigation
                .as_ref()
                .is_none_or(|lineage| !lineage.matches_intent(&event.intent.focus, &event.intent))
        {
            return Err(rule_broken!());
        }
        Ok(input.source.clone())
    }

    pub(super) fn validate_source_read_revision(
        &mut self,
        before: Option<&DiagnosticEpisode>,
        revision: &DiagnosticRevision,
        result_source: Option<&CollectionDescription>,
        input: &DiagnosticInput,
        unproven: bool,
    ) -> Judged<()> {
        for stage in revision.episode.source_reads.iter() {
            if is_known(before, stage) || stage.asked_as.is_some() {
                continue;
            }
            self.validate_source_stage(before, revision, stage, result_source, input, unproven)?;
        }
        Ok(())
    }

    fn validate_source_stage(
        &mut self,
        before: Option<&DiagnosticEpisode>,
        revision: &DiagnosticRevision,
        stage: &SourceReadStage,
        result_source: Option<&CollectionDescription>,
        input: &DiagnosticInput,
        unproven: bool,
    ) -> Judged<()> {
        match &stage.state {
            SourceReadStageState::Pending | SourceReadStageState::Deferred { .. } => {
                if !crate::collector::diagnostics::continuation_due(&revision.episode, &stage.focus) {
                    return Err(rule_broken!());
                }
                if revision
                    .investigation
                    .as_ref()
                    .is_some_and(|event| matches!(event.intent.focus, DiagnosticFocus::SourceRead { .. }))
                {
                    return Err(rule_broken!());
                }
            }
            SourceReadStageState::Recovered => {
                if stage.focus.question.can_start_during(revision.episode.lifecycle) {
                    return Err(rule_broken!());
                }
            }
            SourceReadStageState::Collecting
            | SourceReadStageState::Stopped { .. }
            | SourceReadStageState::Refused { .. } => {
                // An event would name evidence that is lost or doesn't fit.
                if !unproven || revision.investigation.is_some() {
                    stage_event(revision, stage)?;
                }
                let expected = before
                    .ok_or_else(|| rule_broken!())?
                    .transition_source_read(&stage.focus, stage.state.clone())
                    .map_err(Rejected::Rule)?;
                if expected.source_reads != revision.episode.source_reads {
                    return Err(rule_broken!());
                }
            }
            SourceReadStageState::Answered { answer } => {
                let event = stage_event(revision, stage)?;
                let result = (result_source.ok_or_else(|| rule_broken!())?, answer.result());
                let before = before.ok_or_else(|| rule_broken!())?;
                let expected = self.answered(before, &event.intent, &stage.focus, result, input)?;
                if expected.source_reads != revision.episode.source_reads {
                    return Err(rule_broken!());
                }
            }
        }
        Ok(())
    }

    /// The incident as this result leaves it.
    fn answered(
        &mut self,
        asked: &DiagnosticEpisode,
        intent: &DiagnosticInvestigationIntent,
        focus: &SourceReadFocus,
        (source, result): (&CollectionDescription, &DiagnosticCaptureRef),
        input: &DiagnosticInput,
    ) -> Result<DiagnosticEpisode> {
        let (basis_source, basis) = self.diagnostic_reference(&focus.basis)?;
        let rows = input.rows.iter().map(|row| (&row.reference, &row.row)).collect::<Vec<_>>();
        asked.complete_source_read_from_originals(intent, &basis_source, &basis, source, result, &rows)
    }

    /// An incident can only take over an answer that another one really has, or that this input brings to another one.
    pub(super) fn validate_shared_answers<'a>(
        &mut self,
        before: Option<&DiagnosticEpisode>,
        episode: &DiagnosticEpisode,
        others: impl Iterator<Item = &'a DiagnosticEpisode> + Clone,
        input: &DiagnosticInput,
    ) -> Judged<()> {
        for stage in episode.source_reads.iter().filter(|stage| !is_known(before, stage)) {
            let Some(asked) = &stage.asked_as else { continue };
            let gave_it = |asker: &DiagnosticEpisode| gave_answer(asker, episode, stage);
            if !others.clone().any(gave_it) && !self.asker_with_answer(asked, input)?.as_ref().is_some_and(gave_it) {
                return Err(rule_broken!());
            }
        }
        Ok(())
    }

    /// The one that asked, as the answer of this input leaves it. The history may refuse just that step, and then only
    /// the others have the answer.
    fn asker_with_answer(
        &mut self,
        asked: &SourceReadFocus,
        input: &DiagnosticInput,
    ) -> Result<Option<DiagnosticEpisode>> {
        let Some(intent) = input.investigation_intent()? else { return Ok(None) };
        let open = input.checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes);
        let asker = open.into_iter().find(|episode| episode.id == intent.episode_id);
        let (Some(asker), DiagnosticFocus::SourceRead { focus }) = (asker, &intent.focus) else { return Ok(None) };
        if **focus != *asked || !input.source.observation.is_source_read_result() {
            return Ok(None);
        }
        self.answered(asker, intent, asked, (&input.source, &input.parent), input).map(Some)
    }
}

fn is_known(before: Option<&DiagnosticEpisode>, stage: &SourceReadStage) -> bool {
    before.and_then(|episode| episode.source_reads.get_focus(&stage.focus)) == Some(stage)
}

/// Whether the incident took over this stage from this other one. Only the one that asked passes its answer on.
fn gave_answer(asker: &DiagnosticEpisode, taker: &DiagnosticEpisode, stage: &SourceReadStage) -> bool {
    let own = stage.asked_as.as_ref().and_then(|asked| asker.source_reads.get_focus(asked));
    asker.scope.same_scope(&taker.scope) && own.is_some_and(|own| own.asked_as.is_none() && own.state == stage.state)
}

fn stage_event<'a>(
    revision: &'a DiagnosticRevision,
    stage: &SourceReadStage,
) -> Judged<&'a DiagnosticInvestigationEvent> {
    let event = revision.investigation.as_ref().ok_or_else(|| rule_broken!())?;
    match &event.intent.focus {
        DiagnosticFocus::SourceRead { focus } if **focus == stage.focus && stage.records_outcome(&event.outcome) => {
            Ok(event)
        }
        _ => Err(rule_broken!()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::current_execution_profile::same_plan::session_with_plan;
    use culprit_core::telemetry::SourceReadStageState;

    const PLAN: &str = "FEDCBA9876543210";

    fn has_answer(episode: &DiagnosticEpisode) -> bool {
        episode.source_reads.iter().any(|stage| matches!(stage.state, SourceReadStageState::Answered { .. }))
    }

    #[test]
    fn an_incident_takes_over_the_answer_about_the_same_statement_and_plan() {
        let asked = session_with_plan("42", PLAN).answered();
        for (session, plan, shares) in [("43", PLAN, true), ("43", "0000000000000001", false), ("42", PLAN, false)] {
            let waiting = session_with_plan(session, plan).asked();
            let took_over = waiting.answered_by(&asked).unwrap();
            assert_eq!(took_over.is_some(), shares, "session {session} with plan {plan}");
            let Some(took_over) = took_over else { continue };
            assert!(has_answer(&took_over) && took_over.only_took_over_answers(&waiting));
            let stage = took_over.source_reads.iter().next().unwrap();
            assert_eq!(stage.asked_as.as_deref(), asked.source_reads.iter().next().map(|stage| &stage.focus));
            assert!(!stage.needs_admission(), "nothing is left to ask");
        }
    }

    /// An answer that was taken over says whose it is, and it is never passed on as somebody's own.
    #[test]
    fn an_answer_counts_as_shared_only_while_the_incident_that_asked_has_it() {
        let (first, second) = (session_with_plan("42", PLAN), session_with_plan("43", PLAN));
        let (asked, waiting) = (first.answered(), second.asked());
        let took_over = waiting.answered_by(&asked).unwrap().unwrap();
        let stage = took_over.source_reads.iter().next().unwrap();
        assert!(gave_answer(&asked, &took_over, stage));
        assert!(!gave_answer(&first.asked(), &took_over, stage), "the other one still waits for its answer");
        assert!(!gave_answer(&took_over, &took_over, stage), "its own copy proves nothing");
        assert!(!is_known(Some(&waiting), stage) && is_known(Some(&took_over), stage), "what was checked once stays");
        let third = session_with_plan("44", PLAN).asked();
        assert!(third.answered_by(&took_over).unwrap().is_none(), "only the one that asked passes it on");
        assert!(third.answered_by(&asked).unwrap().is_some());
    }

    #[test]
    fn an_incident_that_asked_itself_took_nothing_over() {
        let session = session_with_plan("42", PLAN);
        assert!(!session.answered().only_took_over_answers(&session.asked()));
    }
}
