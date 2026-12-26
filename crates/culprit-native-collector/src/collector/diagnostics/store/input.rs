use super::*;
use crate::collector::{
    delivery::recovery::too_large,
    diagnostics::Inputs,
    outbox::{ChosenInput, PassedOver, SelectedInput, UnusableAnswer, is_missing, queue_room},
};
use culprit_collector_host::outbox::room::{Entrant, Kept, QueueRoom, Space};
use culprit_core::telemetry::MssqlDiagnosticFocus;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error::{NamedRule, RuleLocator},
    error_detail::{CollectionStop, DeliveryProblem},
};
use culprit_protocol::replication_pressure::{REPLICATION_PRESSURE_CAPTURE_COUNT, ReplicationSource};
use culprit_protocol::{
    CollectionTarget, DiagnosisRefusal, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity,
    TelemetryStream,
};
mod rows;
pub(super) use rows::RowSelection;
use rows::referenced_rows;

/// Holds what one step of the analysis or of the questions reads. There is only one reader, so a new process releases what
/// an interrupted one left behind.
const READER: &str = "reader";
/// So many targets with an older capture are passed over in the search for a poll. This bounds one look at a long queue.
const MAX_OTHERS: usize = 64;

/// An input whose turn it is, or why nobody can tell whose it is.
type WaitingInput = std::result::Result<SelectedInput, (SelectedInput, culprit_model::Error)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputInstallation {
    Pending { generation: i64 },
    EvidenceOnly,
}

enum ReferenceUse {
    Evidence,
    ActivityAuthority,
}

pub(in crate::collector::diagnostics) struct QuarantinedInput {
    pub(in crate::collector::diagnostics) connection: String,
    pub(in crate::collector::diagnostics) target: CollectionTarget,
    pub(in crate::collector::diagnostics) rule: Option<String>,
}

/// One fully authenticated local/restored body. A selected batch keeps it only while checking that capture.
pub(in crate::collector::diagnostics) struct DiagnosticReferenceRows {
    pub(in crate::collector::diagnostics) parent: DiagnosticCaptureRef,
    pub(in crate::collector::diagnostics) source: CollectionDescription,
    pub(in crate::collector::diagnostics) investigation: Option<DiagnosticInvestigationLineage>,
    pub(in crate::collector::diagnostics) rows: Vec<DiagnosticInputRow>,
}

impl DiagnosticReferenceRows {
    fn original_rows(&self) -> Vec<DiagnosticOriginalRow<'_>> {
        self.rows.iter().map(DiagnosticInputRow::original).collect()
    }
}

#[cfg(any(test, feature = "test-support"))]
std::thread_local! { static REFERENCE_BODY_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(any(test, feature = "test-support"))]
pub(super) fn count_reference_body_reads<T>(read: impl FnOnce() -> Result<T>) -> Result<(T, usize)> {
    let previous = REFERENCE_BODY_READS.replace(0);
    let result = read();
    let count = REFERENCE_BODY_READS.replace(previous);
    result.map(|value| (value, count))
}

impl CaptureStore {
    pub(super) fn diagnostic_input_state(
        &self,
        reference: &DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<DiagnosticInputState> {
        if !reference.is_valid() || controller_version == 0 {
            return Err(locate_error!(integrity()));
        }
        let stored = self.journal.with_conn(|conn| stored::acknowledgement(conn, &reference.capture.observation_id))?;
        let Some(stored) = stored else {
            return Ok(DiagnosticInputState::Missing);
        };
        let parent: DiagnosticCaptureRef = decode(&stored.parent)?;
        let source: CollectionDescription = decode(&stored.source)?;
        let investigation = decode_investigation(stored.investigation.as_deref())?;
        if parent != *reference
            || stored.controller_version != controller_version
            || stored.evidence_only && !stored.acknowledged
            || source.captured_range().map_err(|_| locate_error!(integrity()))?.scope_id != parent.source_scope_id
            || !eligible_source(&source, investigation.as_ref())? && !stored.evidence_only
        {
            return Err(locate_error!(integrity()));
        }
        Ok(if stored.evidence_only {
            DiagnosticInputState::EvidenceOnly
        } else if stored.acknowledged {
            DiagnosticInputState::Consumed
        } else {
            DiagnosticInputState::Pending
        })
    }

    /// Whether nothing of this input has to come back from the archive: it is done, or its rows are still here. A
    /// damaged original doesn't count, because the archive's copy can take its place.
    pub(super) fn holds_diagnostic_input(&mut self, reference: &DiagnosticCaptureRef) -> Result<bool> {
        let id = &reference.capture.observation_id;
        Ok(match self.diagnostic_input_state(reference, DIAGNOSTIC_CONTROLLER_VERSION)? {
            DiagnosticInputState::Missing | DiagnosticInputState::EvidenceOnly => false,
            DiagnosticInputState::Consumed => true,
            DiagnosticInputState::Pending => {
                self.journal.with_conn(|conn| stored::is_restored(conn, id))?
                    || self.validated(id).is_ok_and(|held| held.manifest_sha == reference.manifest_sha256)
            }
        })
    }

    pub(super) fn next_diagnostic_input(&mut self, controller_version: u32) -> Result<Option<DiagnosticInput>> {
        let next = self.next_diagnostic_input_beside(controller_version, Inputs::All, &PassedOver::default(), 0)?;
        next.map(|(_, input)| input.map(|input| *input).map_err(|(_, error)| error)).transpose()
    }

    /// The next pending input of a target that isn't waiting, with the position of the last one passed over. One that
    /// can't be read any more is lost, and the search goes on. One that can't be loaded for another reason is named, so
    /// that the others needn't wait for it.
    pub(super) fn next_diagnostic_input_beside(
        &mut self,
        controller_version: u32,
        inputs: Inputs,
        waiting: &PassedOver,
        mut passed: i64,
    ) -> Result<Option<(i64, ChosenInput)>> {
        while let Some((next, found)) = self.next_waiting(controller_version, inputs, waiting, passed)? {
            passed = next;
            let selected = match found {
                Ok(selected) => selected,
                Err(unread) => return Ok(Some((passed, Err(unread)))),
            };
            match self.input_or_loss(&selected.observation, controller_version) {
                Ok(None) => {}
                Ok(Some(input)) => return Ok(Some((passed, Ok(Box::new(input))))),
                Err(error) => return Ok(Some((passed, Err((selected, error))))),
            }
        }
        Ok(None)
    }

    /// None when the capture of this input is in quarantine. Nobody can make its diagnosis any more, so the input is done
    /// and counted. Every incident stays as it was.
    fn input_or_loss(&mut self, id: &str, controller_version: u32) -> Result<Option<DiagnosticInput>> {
        let error = match self.diagnostic_input(id, controller_version) {
            Err(error) if is_missing(&error) => error,
            input => return input.map(Some),
        };
        let Some(QuarantinedInput { connection, target, rule }) = self.quarantined_input(id)? else {
            return Err(error);
        };
        self.journal.with_tx(|tx| stored::discard(tx, id))?;
        self.losses.diagnoses.push((connection, target, DiagnosisRefusal::Quarantined { rule }));
        Ok(None)
    }

    /// What is wrong with this answer, if nobody can use it. One in quarantine whose diagnosis was made before was used.
    pub(super) fn unusable_answer(&self, id: &str) -> Result<Option<UnusableAnswer>> {
        let broken = |rule: &str| locate_error!(integrity()).with_locator(RuleLocator::reported(rule));
        if let Some(rule) = self.journal.with_conn(|conn| stored::broken_rule(conn, id))? {
            return Ok(Some(UnusableAnswer::Misfit(broken(&rule))));
        }
        if !self.is_quarantined(id)? || self.journal.with_conn(|conn| stored::acknowledgement(conn, id))?.is_some() {
            return Ok(None);
        }
        let rule = self.journal.capture(id)?.quarantine_rule;
        Ok(Some(UnusableAnswer::Damaged(broken(rule.as_ref().map_or("", NamedRule::as_str)))))
    }

    /// Whose input this is and why its capture is in quarantine, if it is.
    pub(in crate::collector::diagnostics) fn quarantined_input(&self, id: &str) -> Result<Option<QuarantinedInput>> {
        if !self.is_quarantined(id)? {
            return Ok(None);
        }
        let rule = self.journal.capture(id)?.quarantine_rule.map(|rule| rule.as_str().to_owned());
        let input = self
            .journal
            .with_conn(|conn| stored::contents(conn, id))?
            .ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
        let target = decode::<CollectionDescription>(&input.source)?.target;
        Ok(Some(QuarantinedInput { connection: input.connection, target, rule }))
    }

    /// The next one of a target that isn't waiting, with the position of the last one passed over. A target keeps its
    /// order. Among the oldest inputs of all targets, a poll or an answer goes before any other capture.
    fn next_waiting(
        &self,
        controller_version: u32,
        inputs: Inputs,
        waiting: &PassedOver,
        mut passed: i64,
    ) -> Result<Option<(i64, WaitingInput)>> {
        let (mut position, mut others) = (passed, Vec::<(String, String)>::new());
        while others.len() < MAX_OTHERS
            && let Some((next, id)) =
                self.journal.with_conn(|conn| stored::next_input(conn, controller_version, position))?
        {
            position = next;
            let known = match self.input_target(&id) {
                _ if waiting.inputs.contains(&id) => None,
                Ok((target, _)) if waiting.targets.contains(&target) => None,
                Ok((target, _)) if waiting.from.get(&target).is_some_and(|first| position >= *first) => None,
                Ok(known) => Some(known),
                Err(error) => {
                    return Ok(Some((passed, Err((SelectedInput { observation: id, target: None }, error)))));
                }
            };
            let Some((target, is_quick)) = known else {
                if others.is_empty() {
                    passed = position;
                }
                continue;
            };
            if !others.iter().any(|(known, _)| *known == target) {
                if is_quick {
                    return Ok(Some((passed, Ok(SelectedInput { observation: id, target: Some(target) }))));
                }
                others.push((target, id));
            }
        }
        let oldest = others.into_iter().next().filter(|_| inputs == Inputs::All);
        Ok(oldest.map(|(target, id)| (passed, Ok(SelectedInput { observation: id, target: Some(target) }))))
    }

    /// The target whose checkpoint the analysis of this input continues, and whether this is a poll or an answer.
    fn input_target(&self, id: &str) -> Result<(String, bool)> {
        let stored = self.acknowledgement(id)?;
        let source: CollectionDescription = decode(&stored.source)?;
        let investigation = decode_investigation(stored.investigation.as_deref())?;
        let is_quick = investigation.is_some() || Entrant::collected(source.observation.collection()) == Entrant::Poll;
        Ok((controller_target(&source, investigation.as_ref())?.telemetry_id()?, is_quick))
    }

    fn acknowledgement(&self, id: &str) -> Result<stored::StoredDiagnosticAcknowledgement> {
        let stored = self.journal.with_conn(|conn| stored::acknowledgement(conn, id))?;
        stored.ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))
    }

    /// What this input is a read of. It says that without the rows.
    pub(in crate::collector::diagnostics) fn diagnostic_source(&self, id: &str) -> Result<CollectionDescription> {
        decode(&self.acknowledgement(id)?.source)
    }

    pub(crate) fn diagnostic_input(&mut self, id: &str, controller_version: u32) -> Result<DiagnosticInput> {
        let input = self.diagnostic_input_base(id, controller_version)?;
        self.populate_original_history(input)
    }

    // Only a view returned by the canonical/restored body owner may supply these rows. The serialized
    // commit still reloads its journal metadata/head and authenticates the complete historical priors.
    pub(super) fn diagnostic_input_from_reference_rows(
        &mut self,
        original: &DiagnosticReferenceRows,
        controller_version: u32,
    ) -> Result<DiagnosticInput> {
        let input = self.diagnostic_input_base_with_rows(
            &original.parent.capture.observation_id,
            controller_version,
            Some(original),
        )?;
        self.populate_original_history(input)
    }

    fn populate_original_history(&mut self, mut input: DiagnosticInput) -> Result<DiagnosticInput> {
        input.historical_episodes =
            self.original_history_episodes(&input.source, &input.parent, &input.rows, input.original_history.as_ref())?;
        input.historical_episodes.retain(|episode| {
            !input
                .checkpoint
                .as_ref()
                .is_some_and(|checkpoint| checkpoint.episodes.iter().any(|active| active.id == episode.id))
        });
        Ok(input)
    }

    fn pinned_predecessors(
        &mut self,
        parent: &DiagnosticCaptureRef,
        max_count: u32,
    ) -> Result<Vec<DiagnosticReferenceRows>> {
        let id = &parent.capture.observation_id;
        let limit = max_count.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        let ids = self
            .journal
            .with_conn(|conn| capture_journal::pins::targets(conn, &format!("input:{id}"), Some(id), limit))?;
        if ids.len() > max_count as usize {
            return Err(locate_error!(integrity()));
        }
        // The history of this diagnosis is shorter by a sample that is damaged by now.
        let mut held = ids.iter().map(|id| self.diagnostic_reference_rows(id)).collect::<Vec<_>>();
        held.retain(|rows| !rows.as_ref().is_err_and(is_missing));
        held.into_iter().collect()
    }

    fn replication_predecessors(&mut self, parent: &DiagnosticCaptureRef) -> Result<Vec<ReplicationHistoryFrame>> {
        self.pinned_predecessors(parent, REPLICATION_PRESSURE_CAPTURE_COUNT - 1)?
            .into_iter()
            .map(|original| {
                ReplicationHistoryFrame::from_rows(&original.source, &original.parent, &original.original_rows())?
                    .ok_or_else(|| locate_error!(integrity()))
            })
            .collect()
    }

    fn counter_predecessors(&mut self, parent: &DiagnosticCaptureRef, depth: u32) -> Result<Vec<CounterIncidentFrame>> {
        self.pinned_predecessors(parent, depth)?
            .into_iter()
            .map(|original| {
                let evidence =
                    DiagnosticOriginalEvidence::new(&original.source, &original.parent, &original.original_rows())?;
                evidence.into_counter_frame().ok_or_else(|| locate_error!(integrity()))
            })
            .collect()
    }
    pub(super) fn diagnostic_input_base(&mut self, id: &str, controller_version: u32) -> Result<DiagnosticInput> {
        self.diagnostic_input_base_with_rows(id, controller_version, None)
    }

    fn diagnostic_input_base_with_rows(
        &mut self,
        id: &str,
        controller_version: u32,
        original: Option<&DiagnosticReferenceRows>,
    ) -> Result<DiagnosticInput> {
        let stored = self
            .journal
            .with_conn(|conn| stored::contents(conn, id))?
            .ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
        let parent: DiagnosticCaptureRef = decode(&stored.parent)?;
        let source: CollectionDescription = decode(&stored.source)?;
        let investigation = decode_investigation(stored.investigation.as_deref())?;
        if !parent.is_valid()
            || parent.capture.observation_id != id
            || stored.version != controller_version
            || source.captured_range()?.scope_id != parent.source_scope_id
        {
            return Err(locate_error!(integrity()));
        }
        let rows = if let Some(original) = original {
            if original.parent != parent
                || original.source != source
                || encode_investigation(original.investigation.as_ref())?
                    != encode_investigation(investigation.as_ref())?
            {
                return Err(locate_error!(integrity()));
            }
            rows::select_diagnostic_references(&source, investigation.as_ref(), &original.rows)?
        } else if let Some(restored) = stored.restored {
            if restored.len() > MAX_RESTORED_INPUT_BYTES
                || stored.checksum.as_deref()
                    != Some(restored_checksum(&parent, &source, investigation.as_ref(), &restored)?.as_str())
            {
                return Err(locate_error!(integrity()));
            }
            positioned_references(&parent, &source, decode(&restored)?, investigation.as_ref())?
        } else {
            let (validated, rows) = self.validated_rows(id, RowSelection::Diagnostic)?;
            if validated.manifest_sha != parent.manifest_sha256
                || validated.manifest.description.as_ref() != Some(&source)
                || encode_investigation(validated.manifest.investigation.as_ref())?
                    != encode_investigation(investigation.as_ref())?
            {
                return Err(locate_error!(integrity()));
            }
            referenced_rows(&parent, &source, rows, investigation.as_ref())?
        };
        let key = controller_key(&parent, controller_target(&source, investigation.as_ref())?, controller_version)?;
        let head = self.journal.with_conn(|conn| stored::saved_checkpoint::<DiagnosticEpisode>(conn, &key))?;
        let (expected_head, checkpoint) =
            head.map(|(receipt, checkpoint)| (receipt.capture.observation_id, checkpoint)).unzip();
        let original_history = stored.original_history.as_deref().map(decode).transpose()?;
        Ok(DiagnosticInput {
            original_history,
            historical_episodes: vec![],
            counter_predecessors: match counter_history_depth(&source) {
                0 => Vec::new(),
                depth => self.counter_predecessors(&parent, depth)?,
            },
            replication_predecessors: if source.replication_trend_context().is_some() {
                self.replication_predecessors(&parent)?
            } else {
                vec![]
            },
            parent: parent.clone(),
            source: source.clone(),
            investigation,
            connection: stored.connection,
            rows,
            controller_version,
            checkpoint,
            expected_head,
        })
    }

    pub(in crate::collector::diagnostics) fn diagnostic_reference(
        &mut self,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<(CollectionDescription, ExportedRecord)> {
        self.diagnostic_reference_for(reference, ReferenceUse::Evidence)
    }

    fn diagnostic_reference_for(
        &mut self,
        reference: &DiagnosticEvidenceRef,
        purpose: ReferenceUse,
    ) -> Result<(CollectionDescription, ExportedRecord)> {
        if !reference.is_valid() {
            return Err(locate_error!(integrity()));
        }
        let DiagnosticReferenceRows { parent, source, rows, .. } =
            self.diagnostic_reference_rows(&reference.capture.observation_id)?;
        if parent != reference.capture_ref() {
            return Err(locate_error!(integrity()));
        }
        let position =
            rows.iter().position(|row| row.reference == *reference).ok_or_else(|| locate_error!(integrity()))?;
        if matches!(purpose, ReferenceUse::ActivityAuthority) {
            let NativeRecordIdentity::Activity(key) = &reference.native_key else {
                return Err(locate_error!(integrity()));
            };
            let original = rows
                .iter()
                .map(|row| {
                    let TelemetryRecord::Activity(observation) = &row.row.record else {
                        return Err(locate_error!(integrity()));
                    };
                    Ok(ActivityFrameRow { observation, reference: Some(&row.reference) })
                })
                .collect::<Result<Vec<_>>>()?;
            let frame = ActivityFrameEvidence::new(&source, &original, true)?;
            if !frame.has_session_generation_authority(&key.session) {
                return Err(locate_error!(CollectionStop::SourceChanged.error()));
            }
        }
        rows.into_iter().nth(position).map(|row| (source, row.row)).ok_or_else(|| locate_error!(integrity()))
    }

    pub(in crate::collector::diagnostics) fn diagnostic_reference_rows(
        &mut self,
        id: &str,
    ) -> Result<DiagnosticReferenceRows> {
        let restored = self.journal.with_conn(|conn| stored::contents(conn, id))?;
        let (parent, source, investigation, rows) =
            if let Some(stored) = restored.filter(|stored| stored.restored.is_some()) {
                #[cfg(any(test, feature = "test-support"))]
                {
                    REFERENCE_BODY_READS.set(REFERENCE_BODY_READS.get() + 1);
                }
                let restored = stored.restored.as_deref().ok_or_else(|| locate_error!(integrity()))?;
                let parent = decode::<DiagnosticCaptureRef>(&stored.parent)?;
                let source = decode::<CollectionDescription>(&stored.source)?;
                let investigation = decode_investigation(stored.investigation.as_deref())?;
                if restored.len() > MAX_RESTORED_INPUT_BYTES
                    || stored.checksum.as_deref()
                        != Some(restored_checksum(&parent, &source, investigation.as_ref(), restored)?.as_str())
                {
                    return Err(locate_error!(integrity()));
                }
                let rows = positioned_references(&parent, &source, decode(restored)?, investigation.as_ref())?;
                (parent, source, investigation, rows)
            } else {
                return self.canonical_diagnostic_reference_rows(id);
            };
        Ok(DiagnosticReferenceRows { parent, source, investigation, rows })
    }

    pub(super) fn canonical_diagnostic_reference_rows(&mut self, id: &str) -> Result<DiagnosticReferenceRows> {
        #[cfg(any(test, feature = "test-support"))]
        {
            REFERENCE_BODY_READS.set(REFERENCE_BODY_READS.get() + 1);
        }
        let (validated, rows) = self.validated_rows(id, RowSelection::All)?;
        let parent = DiagnosticCaptureRef {
            capture: validated.manifest.capture.clone(),
            manifest_sha256: validated.manifest_sha.clone(),
            source_scope_id: validated.range()?.scope_id,
        };
        let source = validated.manifest.description.ok_or_else(|| locate_error!(integrity()))?;
        let investigation = validated.manifest.investigation;
        let rows = referenced_rows(&parent, &source, rows, None)?;
        Ok(DiagnosticReferenceRows { parent, source, investigation, rows })
    }

    /// What an answer finds if its record is another one by now.
    #[cfg(test)]
    pub(in crate::collector::diagnostics) fn planted_answer(&self) -> Judged<()> {
        if self.refuses_answers {
            return Err(Rejected::Rule(locate_error!(integrity(), "diagnostic.answer.planted")));
        }
        Ok(())
    }

    pub(crate) fn verify_focus_parent(&mut self, focus: &ActivityRequestFocus) -> Judged<()> {
        let (source, row) = self.diagnostic_reference_for(&focus.parent, ReferenceUse::ActivityAuthority)?;
        let TelemetryRecord::Activity(original) = &row.record else {
            return Err(rule_broken!());
        };
        if !focus.matches_parent(&source, original, &focus.parent) {
            return Err(rule_broken!());
        }
        Ok(())
    }

    pub(super) fn verify_page_writer_focus(&mut self, focus: &PageWaitWriterFocus) -> Judged<()> {
        self.page_writer_contexts(focus).map(|_| ())
    }

    /// The original frame is authenticated before native page capture. Its member/role are never filled later.
    pub(super) fn verified_page_task_activity(&mut self, activity: &DiagnosticCaptureRef) -> Judged<DiagnosticInput> {
        if !activity.is_valid() {
            return Err(rule_broken!());
        }
        let original = self.diagnostic_input(&activity.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        if original.parent != *activity
            || !matches!(original.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
        {
            return Err(rule_broken!());
        }
        let frame = original.activity_frame()?;
        if !MssqlDiagnosticFocus::supports_page_task_population(&frame) {
            return Err(rule_broken!(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::message!("collection.unsupported"),
            )));
        }
        if !frame.read_complete() {
            return Err(rule_broken!());
        }
        Ok(original)
    }

    pub(super) fn verify_page_task_holder_focus(&mut self, focus: &PageTaskHolderFocus) -> Judged<()> {
        if !focus.is_valid() {
            return Err(rule_broken!());
        }
        let parent =
            self.diagnostic_input(&focus.participant.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        let frame = parent.activity_frame()?;
        let (source, row) = self.diagnostic_reference(&focus.page)?;
        source.authenticates_task_holder(focus, &row.record, &frame).then_some(()).ok_or_else(|| rule_broken!())
    }

    pub(super) fn page_writer_contexts(&mut self, focus: &PageWaitWriterFocus) -> Judged<Vec<DiagnosticEvidenceRef>> {
        if !focus.is_valid() {
            return Err(rule_broken!());
        }
        let original = &focus.waiter.participant;
        let parent = self.diagnostic_input(&original.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        let frame = parent.activity_frame()?;
        let (source, row) = self.diagnostic_reference(&focus.page)?;
        Ok(source.writer_blocking_contexts(focus, &row.record, &frame)?)
    }
    pub(crate) fn verify_source_read_parent(
        &mut self,
        focus: &SourceReadFocus,
        execution: &SourceReadExecutionScope,
    ) -> Judged<()> {
        if !focus.is_valid() {
            return Err(rule_broken!());
        }
        let purpose = if focus.basis.stream == TelemetryStream::ActivityObservations {
            ReferenceUse::ActivityAuthority
        } else {
            ReferenceUse::Evidence
        };
        let (source, row) = self.diagnostic_reference_for(&focus.basis, purpose)?;
        if !focus.matches_basis(&source, &row, execution) {
            return Err(rule_broken!());
        }
        let Some(prerequisite) = focus.prerequisite.observation() else {
            return Ok(());
        };
        let context = self.diagnostic_input(&prerequisite.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        if let Some(participant) =
            focus.prerequisite.activity_participant(&context.source).map_err(|_| rule_broken!())?
        {
            self.verify_focus_parent(participant)?;
        }
        if context.parent != prerequisite.capture_ref()
            || !focus.matches_prerequisite_input(&source, &row, &context.source, &context.original_rows())
        {
            return Err(rule_broken!());
        }
        Ok(())
    }
    pub(crate) fn verify_investigation_intent(&mut self, intent: &DiagnosticInvestigationIntent) -> Judged<()> {
        if !intent.is_valid() {
            return Err(rule_broken!());
        }
        match &intent.focus {
            DiagnosticFocus::SourceRead { focus } => {
                let Some(execution) = intent.native_execution() else {
                    return Err(rule_broken!());
                };
                self.verify_source_read_parent(focus, execution)?;
            }
            DiagnosticFocus::RecordedExecution { focus } => {
                let (source, row) = self.diagnostic_reference(&focus.parent)?;
                if !intent.matches_parent_record(&source, &row) {
                    return Err(rule_broken!());
                }
            }
            _ => self.verify_activity_focus(intent)?,
        }
        if let Some(owner) = &intent.shared_owner {
            let (source, row) = self.diagnostic_reference(owner)?;
            if !intent.matches_shared_owner(&source, &row) {
                return Err(rule_broken!());
            }
        }
        Ok(())
    }

    pub(super) fn diagnostic_owner(
        &mut self,
        identity: &CaptureIdentity,
    ) -> Result<Option<(DiagnosticEvidenceRef, CollectionDescription, ExportedRecord)>> {
        let (validated, rows) = match self.validated_rows(&identity.observation_id, RowSelection::SharedOwner) {
            // The archive may have taken over a capture that nothing here waits for. The next one names the owner again.
            Err(error) if is_missing(&error) => return Ok(None),
            validated => validated?,
        };
        if validated.manifest.capture != *identity {
            return Err(locate_error!(integrity()));
        }
        let source = validated.manifest.description.clone().ok_or_else(|| locate_error!(integrity()))?;
        if !matches!(source.target, CollectionTarget::Shared(_)) {
            return Ok(None);
        }
        if !shared_owner_source(&source) {
            return Ok(None);
        }
        let parent = DiagnosticCaptureRef {
            capture: identity.clone(),
            manifest_sha256: validated.manifest_sha.clone(),
            source_scope_id: source.captured_range()?.scope_id,
        };
        let rows = referenced_rows(&parent, &source, rows, None)?;
        Ok(rows.into_iter().find_map(|row| {
            let TelemetryRecord::Operational(observation) = &row.row.record else {
                return None;
            };
            let positive = source.observation.snapshot()?.sources.iter().any(|coverage| {
                coverage.source == observation.source
                    && coverage.records > 0
                    && matches!(
                        coverage.state,
                        culprit_model::SourceState::Collected | culprit_model::SourceState::Partial
                    )
            });
            positive.then(|| (row.reference, source.clone(), row.row))
        }))
    }
    #[cfg(test)]
    pub(crate) fn restore_diagnostic_input(&mut self, input: RestoredInput) -> Result<()> {
        let generation = self.journal.with_conn(super::retirement::generation)?;
        self.restore_diagnostic_input_at_generation(input, generation)?.saved()
    }
    /// The archive said that this input is pending when the queue had this generation. It is stale if the queue has
    /// retired anything since then, because that may have been the diagnosis of this input.
    pub(crate) fn restore_diagnostic_input_at_generation(
        &mut self,
        input: RestoredInput,
        generation: i64,
    ) -> Result<HistoryStep<()>> {
        self.install_diagnostic_input(input, InputInstallation::Pending { generation }, None)
    }
    /// The evidence, which now stays until `release_evidence`. The archive works beside whoever reads it, and may take a
    /// capture over between any two steps.
    pub(in crate::collector::diagnostics) fn hold_evidence(
        &mut self,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<(CollectionDescription, ExportedRecord)> {
        let evidence = self.diagnostic_reference(reference)?;
        self.hold_capture(&reference.capture)?;
        Ok(evidence)
    }
    pub(in crate::collector::diagnostics) fn hold_diagnostic_input(
        &mut self,
        reference: &DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<Option<Box<DiagnosticInput>>> {
        if self.diagnostic_input_state(reference, controller_version)? == DiagnosticInputState::Missing {
            return Ok(None);
        }
        let input = match self.diagnostic_input(&reference.capture.observation_id, controller_version) {
            // The record of a diagnosed input can outlive its rows.
            Err(error) if is_missing(&error) => return Ok(None),
            input => input?,
        };
        self.hold_capture(&reference.capture)?;
        Ok(Some(Box::new(input)))
    }
    fn hold_capture(&mut self, capture: &CaptureIdentity) -> Result<()> {
        if self.journal.with_conn(|conn| capture_journal::pins::owns_pin(conn, READER, &capture.observation_id))? {
            return Ok(());
        }
        self.journal.with_tx(|tx| capture_journal::pin(tx, READER, &capture.observation_id))
    }
    pub(crate) fn release_evidence(&mut self) -> Result<()> {
        self.journal.with_tx(|tx| capture_journal::unpin_owner(tx, READER))
    }
    /// Held like evidence that was here already.
    pub(crate) fn cache_diagnostic_evidence(&mut self, input: RestoredInput) -> Result<()> {
        self.install_diagnostic_input(input, InputInstallation::EvidenceOnly, Some(READER))?.saved()
    }
    /// Every archived capture clears what nobody holds. Without this, a queue that is being cleared could take the
    /// evidence away again while the rest of the same history is still on its way.
    pub(crate) fn hold_original_history(&mut self, evidence: RestoredInput, holder: &str) -> Result<()> {
        let owner = stored::history_owner(holder);
        self.install_diagnostic_input(evidence, InputInstallation::EvidenceOnly, Some(&owner))?.saved()
    }
    pub(crate) fn release_original_histories(&mut self) -> Result<()> {
        self.journal.with_tx(|tx| {
            stored::release_histories(tx)?;
            super::retirement::compact(tx)
        })
    }
    fn install_diagnostic_input(
        &mut self,
        input: RestoredInput,
        installation: InputInstallation,
        holder: Option<&str>,
    ) -> Result<HistoryStep<()>> {
        if !matches!(&self.authority, RevisionAuthority::Recovery {store_id} if *store_id==input.store_id) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        if !input.parent.is_valid()
            || input.connection.is_empty()
            || input.connection.len() > 256
            || input.connection.chars().any(char::is_control)
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let investigation = encode_investigation(input.investigation.as_ref())?;
        let accepted = match installation {
            InputInstallation::Pending { .. } => eligible_source(&input.source, input.investigation.as_ref())?,
            InputInstallation::EvidenceOnly => evidence_cache_source(&input.source, input.investigation.as_ref())?,
        };
        if !accepted {
            return Err(locate_error!(integrity()));
        }
        let rows =
            positioned_references(&input.parent, &input.source, input.rows.clone(), input.investigation.as_ref())?;
        if rows.iter().any(|row| !row.row.record.is_valid()) {
            return Err(locate_error!(integrity()));
        }
        if input.source.observation.is_source_read_result()
            && !source_read_retains_rows(&input.source, input.investigation.as_ref())?
            && !input.rows.is_empty()
        {
            return Err(locate_error!(integrity()));
        }
        let encoded = encode(&input.rows)?;
        let checksum = restored_checksum(&input.parent, &input.source, input.investigation.as_ref(), &encoded)?;
        let pending = installation != InputInstallation::EvidenceOnly;
        if encoded.len() > MAX_RESTORED_INPUT_BYTES {
            return Err(locate_error!(too_large(encoded.len() as u64, MAX_RESTORED_INPUT_BYTES as u64)));
        }
        let parent_json = encode(&input.parent)?;
        let source_json = encode(&input.source)?;
        let lifecycle = self.lifecycle;
        let limits = self.journal.limits().clone();
        self.journal.with_accounted_tx(|tx| {
            if let InputInstallation::Pending { generation } = installation
                && super::retirement::generation(tx)? != generation
            {
                return Ok(HistoryStep::Stale(locate_error!(DeliveryProblem::Conflict.error())));
            }
            let room = queue_room(tx, &limits, Kept::default())?;
            let added = stored::restore_input(
                tx,
                lifecycle,
                stored::RestoredBody {
                    metadata: stored::NewInput {
                        observation_id: &input.parent.capture.observation_id,
                        revision: input.parent.capture.revision.as_ref(),
                        version: DIAGNOSTIC_CONTROLLER_VERSION,
                        parent_json: &parent_json,
                        source_json: &source_json,
                        connection: &input.connection,
                        investigation: investigation.as_deref(),
                    },
                    encoded: &encoded,
                    checksum: &checksum,
                    evidence_only: !pending,
                },
                |parent, source| {
                    if decode::<DiagnosticCaptureRef>(parent)? != input.parent
                        || decode::<CollectionDescription>(source)? != input.source
                    {
                        return Err(locate_error!(integrity()));
                    }
                    Ok(())
                },
            )?;
            if pending {
                admit_restored(&room, Space { captures: 0, bytes: added })?;
            }
            if let Some(holder) = holder {
                capture_journal::pin(tx, holder, &input.parent.capture.observation_id)?;
            }
            pin_restored_input(tx, &input, installation)?;
            Ok(HistoryStep::Saved(()))
        })
    }
}

/// Whoever waits for room has to get it at some time.
fn admit_restored(room: &QueueRoom, body: Space) -> Result<()> {
    if !room.could_admit(Entrant::Restored, body) {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    room.admit(Entrant::Restored, body)
}

fn pin_restored_input(tx: &CaptureTx<'_>, input: &RestoredInput, installation: InputInstallation) -> Result<()> {
    let id = &input.parent.capture.observation_id;
    let acknowledged = stored::acknowledged(tx, id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    if acknowledged {
        return Ok(());
    }
    capture_journal::pin(tx, &format!("input:{id}"), id)?;
    if installation == InputInstallation::EvidenceOnly {
        return Ok(());
    }

    let owner = format!("focus:{id}");
    if let Some(activity) = input.source.page_wait_targets().and_then(|capture| capture.original_activity) {
        capture_journal::pin(tx, &owner, &activity.capture.observation_id)?;
    }
    let observed;
    let focus = if let Some(intent) = investigation_intent(&input.source, input.investigation.as_ref())? {
        if let Some(shared) = &intent.shared_owner {
            capture_journal::pin(tx, &owner, &shared.capture.observation_id)?;
        }
        Some(&intent.focus)
    } else {
        observed = input.source.diagnostic_focus();
        observed.as_ref()
    };
    if let Some(focus) = focus {
        for reference in focus.references() {
            capture_journal::pin(tx, &owner, &reference.capture.observation_id)?;
        }
    }
    Ok(())
}

impl CaptureStore {
    pub(super) fn restore_diagnostic_checkpoint(
        &mut self,
        recovered: crate::collector::delivery::diagnostic_recovery::RecoveredDiagnosticCheckpoint,
    ) -> Result<()> {
        if !self.lifecycle.allows_restoration() {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let (range, checkpoint) = recovered.into_parts();
        if !matches!(&self.authority, RevisionAuthority::Recovery {store_id} if *store_id==range.store_id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let reference = culprit_evidence::delivery::heads::capture_reference(range.manifest())?;
        if !checkpoint.is_valid()
            || checkpoint.target != range.manifest().source.target
            || encode(&checkpoint)?.len() > MAX_CHECKPOINT_BYTES
        {
            return Err(locate_error!(integrity()));
        }
        let key = checkpoint.key()?;
        self.journal.with_accounted_tx(|tx| {
            if let Some((before, previous)) = stored::saved_checkpoint::<DiagnosticEpisode>(tx, &key)? {
                let prior = before.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
                let current = reference.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
                if prior.outbox_id != current.outbox_id {
                    return Err(locate_error!(DeliveryProblem::Conflict.error()));
                }
                match stored::place(Some(current))?.cmp(&stored::place(Some(prior))?) {
                    std::cmp::Ordering::Less => return Ok(()),
                    std::cmp::Ordering::Equal => {
                        if before != reference || previous != checkpoint {
                            return Err(locate_error!(integrity()));
                        }
                        return Ok(());
                    }
                    std::cmp::Ordering::Greater => {}
                }
            }
            stored::replace_checkpoint(tx, &key, &checkpoint, &reference)
        })
    }
}

impl CaptureStore {
    /// The current checkpoint of one database or shared resource.
    pub(in crate::collector::diagnostics) fn diagnostic_checkpoint(
        &self,
        target: &CollectionTarget,
        version: u32,
    ) -> Result<Option<DiagnosticCheckpoint>> {
        self.checkpoint_at(&culprit_protocol::diagnostic_checkpoint_key(target, version)?)
    }
    pub(super) fn checkpoint_at(&self, key: &str) -> Result<Option<DiagnosticCheckpoint>> {
        let head = self.journal.with_conn(|conn| stored::saved_checkpoint::<DiagnosticEpisode>(conn, key))?;
        Ok(head.map(|(_, checkpoint)| checkpoint))
    }
    pub(super) fn checkpoint_keys(&self, version: u32) -> Result<Vec<String>> {
        self.journal.with_conn(|conn| stored::checkpoint_keys(conn, version))
    }
    pub(super) fn diagnostic_checkpoints(
        &self,
        version: u32,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<DiagnosticCheckpointPage> {
        let page = self.journal.with_conn(|conn| stored::checkpoint_page(conn, version, cursor, limit))?;
        Ok(DiagnosticCheckpointPage { checkpoints: page.checkpoints, next_cursor: page.next_cursor })
    }
}

mod page_focus;
