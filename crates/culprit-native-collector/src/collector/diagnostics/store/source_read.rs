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
        history_missing: bool,
    ) -> Judged<()> {
        for stage in revision.episode.source_reads.iter() {
            if before.and_then(|episode| episode.source_reads.get_focus(&stage.focus)) == Some(stage) {
                continue;
            }
            self.validate_source_stage(before, revision, stage, result_source, input, history_missing)?;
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
        history_missing: bool,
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
                // An event would name the evidence that the archive lost.
                if !history_missing || revision.investigation.is_some() {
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
                let source = result_source.ok_or_else(|| rule_broken!())?;
                let (basis_source, basis) = self.diagnostic_reference(&stage.focus.basis)?;
                let rows = input.rows.iter().map(|row| (&row.reference, &row.row)).collect::<Vec<_>>();
                let expected = before.ok_or_else(|| rule_broken!())?.complete_source_read_from_originals(
                    &event.intent,
                    &basis_source,
                    &basis,
                    source,
                    answer.result(),
                    &rows,
                )?;
                if expected.source_reads != revision.episode.source_reads {
                    return Err(rule_broken!());
                }
            }
        }
        Ok(())
    }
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
