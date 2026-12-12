use super::*;
use culprit_model::locate_error;
mod rows;
pub(super) use rows::RowSelection;
use rows::referenced_rows;

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputInstallation {
    Pending,
    EvidenceOnly,
}

enum ReferenceUse {
    Evidence,
    ActivityAuthority,
}

/// One fully authenticated local/restored body. A selected batch keeps it only while checking that capture.
pub(super) struct DiagnosticReferenceRows {
    pub(super) parent: DiagnosticCaptureRef,
    pub(super) source: CollectionDescription,
    pub(super) investigation: Option<DiagnosticInvestigationLineage>,
    pub(super) rows: Vec<DiagnosticInputRow>,
}

impl DiagnosticReferenceRows {
    fn original_rows(&self) -> Vec<DiagnosticOriginalRow<'_>> {
        self.rows.iter().map(DiagnosticInputRow::original).collect()
    }
}

#[cfg(any(test, feature = "collector-test-support"))]
std::thread_local! { static REFERENCE_BODY_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(any(test, feature = "collector-test-support"))]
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

    pub(super) fn next_diagnostic_input(&mut self, controller_version: u32) -> Result<Option<DiagnosticInput>> {
        let id: Option<String> = self.journal.with_conn(|conn| stored::next_input(conn, controller_version))?;
        id.map(|id| self.diagnostic_input(&id, controller_version)).transpose()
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
        ids.iter().map(|id| self.diagnostic_reference_rows(id)).collect()
    }

    fn replication_predecessors(&mut self, parent: &DiagnosticCaptureRef) -> Result<Vec<ReplicationPressureFrame>> {
        self.pinned_predecessors(parent, REPLICATION_PRESSURE_CAPTURE_COUNT - 1)?
            .into_iter()
            .map(|original| {
                ReplicationPressureFrame::from_rows(&original.source, &original.parent, &original.original_rows())?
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
                evidence.counter_frame().cloned().ok_or_else(|| locate_error!(integrity()))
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
        let head: Option<(String, String)> = self.journal.with_conn(|conn| stored::active_checkpoint(conn, &key))?;
        let (expected_head, checkpoint) = match head {
            Some((capture, json)) => {
                let checkpoint: DiagnosticCheckpoint = decode(&json)?;
                if !checkpoint.is_valid() || checkpoint.key()? != key {
                    return Err(locate_error!(integrity()));
                }
                (Some(capture), Some(checkpoint))
            }
            None => (None, None),
        };
        let original_history = stored.original_history.as_deref().map(decode).transpose()?;
        Ok(DiagnosticInput {
            original_history,
            historical_episodes: vec![],
            counter_predecessors: match counter_history_depth(&source) {
                0 => Vec::new(),
                depth => self.counter_predecessors(&parent, depth)?,
            },
            replication_predecessors: if replication_trend_context(&source).is_some() {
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

    pub(super) fn diagnostic_reference(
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

    pub(super) fn diagnostic_reference_rows(&mut self, id: &str) -> Result<DiagnosticReferenceRows> {
        let restored = self.journal.with_conn(|conn| stored::contents(conn, id))?;
        let (parent, source, investigation, rows) =
            if let Some(stored) = restored.filter(|stored| stored.restored.is_some()) {
                #[cfg(any(test, feature = "collector-test-support"))]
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
        #[cfg(any(test, feature = "collector-test-support"))]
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

    pub(crate) fn verify_focus_parent(&mut self, focus: &ActivityRequestFocus) -> Result<()> {
        let (source, row) = self.diagnostic_reference_for(&focus.parent, ReferenceUse::ActivityAuthority)?;
        let TelemetryRecord::Activity(original) = &row.record else {
            return Err(locate_error!(integrity()));
        };
        if !focus.matches_parent(&source, original, &focus.parent) {
            return Err(locate_error!(integrity()));
        }
        Ok(())
    }

    pub(super) fn verify_page_writer_focus(&mut self, focus: &PageWaitWriterFocus) -> Result<()> {
        self.page_writer_contexts(focus).map(|_| ())
    }

    /// The original frame is authenticated before native page capture. Its member/role are never filled later.
    pub(super) fn verified_page_task_activity(
        &mut self,
        activity: &DiagnosticCaptureRef,
    ) -> Result<(DiagnosticInput, NativeReadContext, Vec<ActivityRequestSelector>)> {
        if !activity.is_valid() {
            return Err(locate_error!(integrity()));
        }
        let original = self.diagnostic_input(&activity.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        if original.parent != *activity
            || !matches!(original.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
        {
            return Err(locate_error!(integrity()));
        }
        let frame = original.activity_frame()?;
        let context = frame.context();
        if !frame.supports_page_task_population(&original.source) {
            return Err(locate_error!(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::message!("collection.unsupported"),
            )));
        }
        let requests = frame.page_wait_task_requests()?;
        Ok((original, context, requests))
    }

    pub(super) fn verify_page_task_holder_focus(&mut self, focus: &PageTaskHolderFocus) -> Result<()> {
        if !focus.is_valid() {
            return Err(locate_error!(integrity()));
        }
        let parent =
            self.diagnostic_input(&focus.participant.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        let frame = parent.activity_frame()?;
        let (source, row) = self.diagnostic_reference(&focus.page)?;
        focus
            .authenticates_originals(&source, &row.record, &frame)
            .then_some(())
            .ok_or_else(|| locate_error!(integrity()))
    }

    pub(super) fn page_writer_contexts(&mut self, focus: &PageWaitWriterFocus) -> Result<Vec<DiagnosticEvidenceRef>> {
        if !focus.is_valid() {
            return Err(locate_error!(integrity()));
        }
        let original = &focus.waiter.participant;
        let parent = self.diagnostic_input(&original.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        let frame = parent.activity_frame()?;
        let (source, row) = self.diagnostic_reference(&focus.page)?;
        focus.blocking_contexts_from_originals(&source, &row.record, &frame)
    }
    pub(crate) fn verify_source_read_parent(
        &mut self,
        focus: &SourceReadFocus,
        execution: &SourceReadExecutionScope,
    ) -> Result<()> {
        if !focus.is_valid() {
            return Err(locate_error!(integrity()));
        }
        let purpose = if focus.basis.stream == TelemetryStream::ActivityObservations {
            ReferenceUse::ActivityAuthority
        } else {
            ReferenceUse::Evidence
        };
        let (source, row) = self.diagnostic_reference_for(&focus.basis, purpose)?;
        if !focus.matches_basis(&source, &row, execution) {
            return Err(locate_error!(integrity()));
        }
        let Some(prerequisite) = focus.prerequisite.observation() else {
            return Ok(());
        };
        let context = self.diagnostic_input(&prerequisite.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        if let Some(participant) =
            focus.prerequisite.activity_participant(&context.source).map_err(|_| locate_error!(integrity()))?
        {
            self.verify_focus_parent(participant)?;
        }
        let rows = context
            .rows
            .iter()
            .map(|row| match &row.row.record {
                TelemetryRecord::Operational(native) => Ok((&row.reference, native)),
                _ => Err(locate_error!(integrity())),
            })
            .collect::<Result<Vec<_>>>()?;
        if context.parent != prerequisite.capture_ref()
            || !focus.matches_prerequisite_input(&source, &row, &context.source, rows)
        {
            return Err(locate_error!(integrity()));
        }
        Ok(())
    }
    pub(crate) fn verify_investigation_intent(&mut self, intent: &DiagnosticInvestigationIntent) -> Result<()> {
        if !intent.is_valid() {
            return Err(locate_error!(integrity()));
        }
        match &intent.focus {
            DiagnosticFocus::SourceRead { focus } => {
                let DiagnosticExecutionBinding::NativeRead { execution } = &intent.execution else {
                    return Err(locate_error!(integrity()));
                };
                self.verify_source_read_parent(focus, execution)?;
            }
            DiagnosticFocus::RecordedExecution { focus } => {
                let (source, row) = self.diagnostic_reference(&focus.parent)?;
                if !intent.matches_parent_record(&source, &row) {
                    return Err(locate_error!(integrity()));
                }
            }
            _ => self.verify_activity_focus(intent)?,
        }
        if let DiagnosticExecutionBinding::Shared { owner } = &intent.execution {
            let (source, row) = self.diagnostic_reference(owner)?;
            if !intent.matches_shared_owner(&source, &row) {
                return Err(locate_error!(integrity()));
            }
        }
        Ok(())
    }

    pub(super) fn diagnostic_owner(
        &mut self,
        identity: &CaptureIdentity,
    ) -> Result<Option<(DiagnosticEvidenceRef, CollectionDescription, ExportedRecord)>> {
        let (validated, rows) = self.validated_rows(&identity.observation_id, RowSelection::SharedOwner)?;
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
    pub(crate) fn restore_diagnostic_input(&mut self, input: RestoredInput) -> Result<()> {
        self.install_diagnostic_input(input, InputInstallation::Pending)
    }
    pub(crate) fn restore_diagnostic_input_at_generation(
        &mut self,
        input: RestoredInput,
        generation: i64,
    ) -> Result<()> {
        if self.journal.with_conn(super::retirement::generation)? != generation {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        self.restore_diagnostic_input(input)
    }
    pub(crate) fn cache_diagnostic_evidence(&mut self, input: RestoredInput) -> Result<()> {
        self.install_diagnostic_input(input, InputInstallation::EvidenceOnly)
    }
    fn install_diagnostic_input(&mut self, input: RestoredInput, installation: InputInstallation) -> Result<()> {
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
            InputInstallation::Pending => eligible_source(&input.source, input.investigation.as_ref())?,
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
        if encoded.len() > MAX_RESTORED_INPUT_BYTES {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        let existing =
            self.journal.with_conn(|conn| stored::retained_input(conn, &input.parent.capture.observation_id))?;
        if let Some(stored) = &existing {
            if decode::<DiagnosticCaptureRef>(&stored.parent)? != input.parent
                || decode::<CollectionDescription>(&stored.source)? != input.source
                || stored.investigation != investigation
            {
                return Err(locate_error!(integrity()));
            }
            if let Some(existing_rows) = &stored.restored {
                if existing_rows != &encoded || stored.checksum.as_deref() != Some(checksum.as_str()) {
                    return Err(locate_error!(integrity()));
                }
                if installation == InputInstallation::Pending && stored.evidence_only {
                    self.journal.with_accounted_tx(|tx| {
                        stored::admit_pending_input(tx, &input.parent.capture.observation_id)?;
                        pin_restored_input(tx, &input, installation)
                    })?;
                }
                return Ok(());
            }
        } else if self.lifecycle.has_epoch() && installation == InputInstallation::Pending {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let parent_json = encode(&input.parent)?;
        let source_json = encode(&input.source)?;
        let metadata_charge = match &existing {
            Some(stored) => stored.metadata_charge()?,
            None => {
                stored::input_metadata_charge(&parent_json, &source_json, &input.connection, investigation.as_deref())?
            }
        };
        let charge = metadata_charge
            .checked_add(encoded.len() as u64)
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
        self.journal.with_accounted_tx(|tx| {
            stored::restore_input(
                tx,
                stored::RestoredBody {
                    metadata: stored::NewInput {
                        observation_id: &input.parent.capture.observation_id,
                        version: DIAGNOSTIC_CONTROLLER_VERSION,
                        parent_json: &parent_json,
                        source_json: &source_json,
                        connection: &input.connection,
                        investigation: investigation.as_deref(),
                    },
                    encoded: &encoded,
                    checksum: &checksum,
                    charge,
                    augment: existing.is_some(),
                    evidence_only: installation == InputInstallation::EvidenceOnly,
                },
            )?;
            pin_restored_input(tx, &input, installation)
        })
    }
}

fn pin_restored_input(tx: &CaptureTx<'_>, input: &RestoredInput, installation: InputInstallation) -> Result<()> {
    let id = &input.parent.capture.observation_id;
    let acknowledged = stored::acknowledged(tx, id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    if acknowledged {
        return Ok(());
    }
    capture_journal::pin(tx, &format!("input:{id}"), id)?;
    if installation != InputInstallation::Pending {
        return Ok(());
    }

    let owner = format!("focus:{id}");
    if let Some(activity) = input.source.observation.page_wait_targets().and_then(|capture| capture.original_activity) {
        capture_journal::pin(tx, &owner, &activity.capture.observation_id)?;
    }
    let focus = if let Some(intent) = investigation_intent(&input.source, input.investigation.as_ref())? {
        if let DiagnosticExecutionBinding::Shared { owner: shared } = &intent.execution {
            capture_journal::pin(tx, &owner, &shared.capture.observation_id)?;
        }
        Some(intent.focus)
    } else {
        input.source.observation.diagnostic_focus()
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
        if self.lifecycle.has_epoch() {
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
        let existing: Option<(String, String)> = self.journal.with_conn(|conn| stored::saved_checkpoint(conn, &key))?;
        if let Some((receipt, json)) = existing {
            let before: DiagnosticCaptureRef = decode(&receipt)?;
            let previous: DiagnosticCheckpoint = decode(&json)?;
            if !before.is_valid() || !previous.is_valid() || previous.key()? != key {
                return Err(locate_error!(integrity()));
            }
            let prior = before.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
            let current = reference.capture.revision.as_ref().ok_or_else(|| locate_error!(integrity()))?;
            if prior.outbox_id != current.outbox_id {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            let rank = |revision: &CaptureRevision| -> Result<(u64, u64)> {
                Ok((
                    revision.owner_epoch.parse().map_err(|_| locate_error!(integrity()))?,
                    revision.sequence.parse().map_err(|_| locate_error!(integrity()))?,
                ))
            };
            match rank(current)?.cmp(&rank(prior)?) {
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
        self.journal.with_accounted_tx(|tx| super::journal::replace_checkpoint(tx, &key, &checkpoint, &reference))
    }
}

impl CaptureStore {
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
