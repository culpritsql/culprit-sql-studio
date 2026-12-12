use super::*;
use crate::failure::journal_failure;
use culprit_model::locate_error;
mod originals;
use originals::CommitOriginals;

// A revision retains the raw roster both as report references and as its immutable input inventory.
const DIAGNOSTIC_PAGE_BYTES: u32 = 512 * 1024;

#[cfg(test)]
mod limits;

struct StoredDiagnosticStep {
    id: String,
    update_digest: String,
    result: Option<String>,
}

fn enroll_step(
    tx: &Transaction<'_>,
    retry: Option<String>,
    identity: &CaptureIdentity,
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
    encoded_update: &str,
    replay_digest: &str,
) -> Result<()> {
    if let Some(id) = retry {
        let removed = tx
            .execute("DELETE FROM diagnostic_steps WHERE observation_id=?1 AND result_json IS NULL", [id])
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        if removed != 1 {
            return Err(locate_error!(integrity()));
        }
    }
    tx.execute(
        "INSERT INTO diagnostic_steps(observation_id,input_id,controller_key,expected_head,step_id,update_json,update_digest,result_json,archived)
         VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,0)",
        params![
            identity.observation_id,
            input.parent.capture.observation_id,
            update.checkpoint.key()?,
            input.expected_head,
            update.step_id,
            encoded_update,
            replay_digest
        ],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

fn local_budget() -> CollectionBudget {
    CollectionBudget {
        page_rows: 128,
        max_snapshot_rows: (MAX_DIAGNOSTIC_EPISODES * 2) as u32,
        page_bytes: DIAGNOSTIC_PAGE_BYTES,
        total_bytes: 16 * 1024 * 1024,
        max_pages: 128,
        max_queries: 1,
        ..Default::default()
    }
}

pub(super) fn diagnostic_request(
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
    target: &CollectionTarget,
) -> Result<CollectionRequest> {
    let subject = match target {
        CollectionTarget::Database(_) => CollectionSubject::Database,
        CollectionTarget::ConfiguredConnection(_) => {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
    };
    Ok(CollectionRequest {
        subject,
        selection: CollectionSelection::Diagnostics {
            parent: input.parent.clone(),
            controller_version: input.controller_version,
            step_id: update.step_id.clone(),
        },
        budget: local_budget(),
    })
}

fn diagnostic_attempts(update: &DiagnosticUpdate) -> impl Iterator<Item = &DiagnosticAttemptReceipt> {
    update.revisions.iter().filter_map(|revision| revision.investigation.as_ref()?.attempt.as_ref())
}

fn diagnostic_originals<'a>(
    input: &'a DiagnosticInput,
    update: &'a DiagnosticUpdate,
) -> impl Iterator<Item = String> + 'a {
    let episodes = update
        .checkpoint
        .episodes
        .iter()
        .chain(&update.historical_episodes)
        .chain(update.revisions.iter().map(|revision| &revision.episode));
    let recoveries = episodes
        .clone()
        .filter_map(|episode| episode.recovery.as_ref())
        .map(|recovery| recovery.capture().capture.observation_id.clone());
    let investigations = diagnostic_attempts(update)
        .filter(|attempt| attempt.manifest_sha256.is_some())
        .map(|attempt| attempt.capture.observation_id.clone());
    let references = episodes
        .flat_map(super::journal::episode_references)
        .chain(update.revisions.iter().flat_map(|revision| &revision.inputs));
    std::iter::once(input.parent.capture.observation_id.clone())
        .chain(recoveries)
        .chain(investigations)
        .chain(references.map(|reference| reference.capture_ref().capture.observation_id))
}

impl Files {
    pub(crate) fn commit_diagnostics(
        &mut self,
        input: DiagnosticInput,
        update: DiagnosticUpdate,
    ) -> Result<CaptureIdentity> {
        if !self.lifecycle.is_recovered() || !self.journal.unfinished()?.is_empty() {
            self.recover()?;
        }
        let existing: Option<StoredDiagnosticStep> = self.journal.with_conn(|conn| {
            conn.query_row(
                "SELECT observation_id,update_digest,result_json FROM diagnostic_steps WHERE input_id=?1 AND step_id=?2",
                params![input.parent.capture.observation_id, update.step_id],
                |row| Ok(StoredDiagnosticStep { id: row.get(0)?, update_digest: row.get(1)?, result: row.get(2)? }),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        })?;
        let replay_digest = update.replay_digest()?;
        let retry = if let Some(stored) = existing {
            if !valid_digest(&stored.update_digest) || stored.update_digest != replay_digest {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            let id = stored.id;
            if let Some(result) = stored.result {
                let receipt: DiagnosticCaptureRef = decode(&result)?;
                if !receipt.is_valid() || receipt.capture.observation_id != id {
                    return Err(locate_error!(integrity()));
                }
                return Ok(receipt.capture);
            }
            let capture = self.journal.capture(&id)?;
            if capture.state == OutboxCaptureState::Ready {
                self.validated(&id)?;
                return Ok(capture.identity);
            }
            if capture.state == OutboxCaptureState::Capturing {
                return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
            }
            Some(id)
        } else {
            None
        };
        self.validate_diagnostic_update(&input, &update)?;
        let controller_target = input.controller_target()?.clone();
        let request = diagnostic_request(&input, &update, &controller_target)?;
        let parts = checkpoint_parts(&update.checkpoint, &request.budget)?;
        let binding = self
            .inherited_binding(diagnostic_originals(&input, &update))?
            // An allocation-only attempt is useful in trusted history but cannot convey saved-route authority.
            .filter(|_| diagnostic_attempts(&update).all(|attempt| attempt.manifest_sha256.is_some()));
        let source = CollectionDescription {
            partition: culprit_core::telemetry::SourcePartition::Target,
            target: controller_target,
            source: DIAGNOSTICS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
                parent: input.parent.clone(),
                controller_version: input.controller_version,
                step_id: update.step_id.clone(),
                analyzed_at: update.analyzed_at.clone(),
                records: update.revisions.len() as u32,
                checkpoint_records: parts.len() as u32,
                scope_bindings: update
                    .checkpoint
                    .episodes
                    .iter()
                    .map(|episode| &episode.scope)
                    .chain(update.revisions.iter().map(|revision| &revision.episode.scope))
                    .map(|scope| Ok((scope.key()?, scope.clone())))
                    .collect::<Result<_>>()?,
            }),
        };
        let encoded_update = encode(&update)?;
        let reservation = self.reserve_local_bound(&input.connection, &request, binding.as_ref(), |tx, identity| {
            enroll_step(tx, retry, identity, &input, &update, &encoded_update, &replay_digest)
        })?;
        let identity = reservation.entry.identity.clone();
        let mut files = crate::record_verification::create_bound(
            self.capture_admission.clone(),
            &reservation.directory,
            request,
            identity.clone(),
            None,
            crate::outbox::saved_binding::for_capture(&reservation.entry),
        )?;
        files.describe(source)?;
        let records = update
            .revisions
            .iter()
            .map(|revision| {
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    DIAGNOSTICS_SOURCE,
                    revision.id.clone(),
                    culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision.clone())),
                ))
            })
            .collect::<Vec<_>>();
        files.write_stream(0, &records)?;
        files.write_stream(1, &parts.into_iter().map(TelemetryRecord::DiagnosticCheckpoint).collect::<Vec<_>>())?;
        files.confirm_source(SourceCompletion::Verified)?;
        let manifest = files.finish(0)?;
        if manifest.status != CollectionStatus::Complete {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        self.finish(reservation)?;
        Ok(identity)
    }

    fn validate_diagnostic_update(&mut self, input: &DiagnosticInput, update: &DiagnosticUpdate) -> Result<()> {
        let mut originals = CommitOriginals::new(
            self.diagnostic_input(&input.parent.capture.observation_id, input.controller_version)?,
        )?;
        let current = originals.current();
        if current.parent != input.parent
            || current.source != input.source
            || current.expected_head != input.expected_head
            || current.checkpoint != input.checkpoint
            || current.original_history != input.original_history
            || current.historical_episodes != input.historical_episodes
            || encode_investigation(current.investigation.as_ref())?
                != encode_investigation(input.investigation.as_ref())?
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let acknowledged: bool = self.journal.with_conn(|conn| {
            conn.query_row(
                "SELECT acknowledged FROM diagnostic_inputs WHERE observation_id=?1 AND controller_version=?2",
                params![input.parent.capture.observation_id, input.controller_version],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        })?;
        // A later investigation advances one episode from an acknowledged baseline. Closed siblings from that
        // same baseline still authenticate its input, but only the episodes being revised belong to this commit.
        let expected_history = input
            .historical_episodes
            .iter()
            .filter(|prior| !acknowledged || update.revisions.iter().any(|revision| revision.episode.id == prior.id));
        if !update.historical_episodes.iter().eq(expected_history) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        if acknowledged
            && (update.revisions.is_empty()
                || update.revisions.iter().any(|revision| revision.previous_revision.is_none()))
        {
            // Retained evidence can support a later CAS transition, but cannot replay baseline admission.
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        if !valid_digest(&update.step_id)
            || canonical_time(&update.analyzed_at).is_err()
            || !update.checkpoint.is_valid()
            || update.checkpoint.input != input.parent
            || update.checkpoint.target != *current.controller_target()?
            || update.checkpoint.controller_version != input.controller_version
            || update.revisions.len() > MAX_DIAGNOSTIC_EPISODES
            || encode(update)?.len() > 2 * MAX_CHECKPOINT_BYTES
        {
            return Err(locate_error!(integrity()));
        }
        let checkpoint_key = update.checkpoint.key()?;
        self.journal.with_conn(|conn| super::journal::validate_transition(conn, &checkpoint_key, update))?;
        let intent = current.investigation_intent()?;
        if let Some(intent) = &intent {
            self.verify_investigation_intent(intent)?;
        }
        let mut known: BTreeSet<String> = current.rows.iter().map(|row| row.reference.key()).collect::<Result<_>>()?;
        // `current` was reconstructed by the Files owner and compared with the supplied input above.
        // Reconciled terminal priors have the same authenticated reference standing as checkpoint priors.
        for previous in
            current.checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes).chain(&current.historical_episodes)
        {
            for reference in super::journal::episode_references(previous) {
                known.insert(reference.key()?);
            }
        }
        let paired_original = if let Some(activity) =
            current.source.observation.page_wait_targets().and_then(|capture| capture.original_activity)
        {
            Some(self.verified_page_task_activity(activity)?.0)
        } else {
            None
        };
        let original_frame = paired_original.as_ref().map(DiagnosticInput::activity_frame).transpose()?;
        let original_rows = current
            .rows
            .iter()
            .map(|row| DiagnosticOriginalRow { reference: &row.reference, record: &row.row.record })
            .collect::<Vec<_>>();
        let original_source = if diagnostic_original_source_kind(&current.source).is_some() {
            Some(
                DiagnosticOriginalEvidence::new(&current.source, &current.parent, &original_rows)?
                    .with_replication_history(current.checkpoint.as_ref(), &current.replication_predecessors)?
                    .with_counter_predecessors(&current.counter_predecessors)?,
            )
        } else {
            None
        };
        for revision in &update.revisions {
            let source_read_result = revision
                .investigation
                .as_deref()
                .map(|event| self.validate_investigation_event(event, &current))
                .transpose()?
                .flatten();
            if revision.previous_revision.is_none() {
                validate_new_episode(&current, &revision.episode, original_frame.as_ref(), original_source.as_ref())?;
            }
            if !revision.is_valid()
                || revision.controller_version != input.controller_version
                || revision.analyzed_at != update.analyzed_at
                || revision.episode.scope.target.telemetry_id()? != current.controller_target()?.telemetry_id()?
                || intent.as_ref().is_some_and(|intent| !intent.permits_result_episode(&revision.episode))
            {
                return Err(locate_error!(integrity()));
            }
            if let Some(intent) = &intent
                && let DiagnosticExecutionBinding::Shared { owner } = &intent.execution
                && (!revision.inputs.contains(intent.focus.parent()) || !revision.inputs.contains(owner))
            {
                return Err(locate_error!(integrity()));
            }
            for reference in &revision.inputs {
                if !known.contains(&reference.key()?) {
                    let (source, row) = originals.reference(self, reference)?;
                    let shared_intent =
                        revision.investigation.as_ref().map(|event| event.intent.as_ref()).or(intent.as_ref());
                    let shared_owner = shared_intent.is_some_and(|intent| {
                        intent.matches_episode(&revision.episode)
                            && matches!(&intent.execution, DiagnosticExecutionBinding::Shared { owner } if owner.as_ref() == reference)
                            && intent.matches_shared_owner(&source, &row)
                    });
                    if source.target.telemetry_id()? != revision.episode.scope.target.telemetry_id()? && !shared_owner {
                        return Err(locate_error!(integrity()));
                    }
                    known.insert(reference.key()?);
                }
            }
            for reference in
                [&revision.episode.first, &revision.episode.latest].into_iter().chain(revision.episode.peak.iter())
            {
                if !known.contains(&reference.key()?) {
                    return Err(locate_error!(integrity()));
                }
            }
            if let Some(report) = &revision.episode.report {
                let previous_report = current
                    .checkpoint
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.episodes.iter().find(|episode| episode.id == revision.episode.id))
                    .and_then(|episode| episode.report.as_ref());
                if previous_report != Some(report) {
                    let (source, row) = originals.reference(self, report.evidence())?;
                    if !report.matches_observation(&revision.episode, &source, &row) {
                        return Err(locate_error!(integrity()));
                    }
                    let focus = source.observation.focus();
                    if !matches!(report, DiagnosticReport::OriginalObservation { .. }) && focus.is_none() {
                        return Err(locate_error!(integrity()));
                    }
                    match &source.observation {
                        obs if obs.page_wait_writer_focus().is_some() => (),
                        obs if let Some(focus) = obs.page_task_holder_focus() => {
                            self.verify_page_task_holder_focus(focus)?
                        }
                        _ => {
                            if let Some(focus) = focus {
                                self.verify_focus_parent(focus)?;
                            }
                        }
                    }
                    let report_input =
                        originals.input(self, &report.evidence().capture_ref(), input.controller_version)?;
                    let report_intent = report_input.investigation_intent()?;
                    if report_input.parent != report.evidence().capture_ref()
                        || report_input.source != source
                        || report_input.controller_target()?.telemetry_id()?
                            != revision.episode.scope.target.telemetry_id()?
                        || report_intent.as_ref().is_some_and(|intent| !intent.matches_episode(&revision.episode))
                        || focus.is_some_and(|focus| !revision.inputs.contains(&focus.parent))
                    {
                        return Err(locate_error!(integrity()));
                    }
                    self.validate_report_participants(
                        report,
                        &revision.episode,
                        &source,
                        &row,
                        &report_input,
                        original_source.as_ref(),
                    )?;
                    if let Some(intent) = &report_intent {
                        self.verify_investigation_intent(intent)?;
                        if let DiagnosticExecutionBinding::Shared { owner } = &intent.execution
                            && !revision.inputs.contains(owner)
                        {
                            return Err(locate_error!(integrity()));
                        }
                    }
                }
            }
            let prior = current.previous_episode(&revision.episode.id);
            self.validate_source_read_revision(prior, revision, source_read_result.as_ref(), &current)?;
            if revision.episode.lifecycle == DiagnosticLifecycle::Resolved
                && prior.is_none_or(|episode| episode.lifecycle != DiagnosticLifecycle::Resolved)
            {
                let proof = revision.episode.recovery.as_ref().ok_or_else(|| locate_error!(integrity()))?;
                let matches_source = match &intent {
                    Some(intent) => {
                        proof.matches_source_with_intent(&revision.episode, &current.source, &current.parent, intent)
                    }
                    None => proof.matches_source(&revision.episode, &current.source, &current.parent),
                };
                if !matches_source {
                    return Err(locate_error!(integrity()));
                }
                if matches!(proof, DiagnosticRecoveryProof::CompleteScope { .. })
                    && current.rows.iter().any(|row| {
                        matches!(&row.row.record, TelemetryRecord::Activity(observation)
                            if Some(&observation.key) == revision.episode.signal.activity_key())
                    })
                {
                    return Err(locate_error!(integrity()));
                }
                if matches!(revision.episode.signal, DiagnosticSignal::OriginalObservation { .. })
                    && original_source.as_ref().and_then(|original| original.recovery_proof(&revision.episode)).as_ref()
                        != Some(proof)
                {
                    return Err(locate_error!(integrity()));
                }
                if let DiagnosticRecoveryProof::FocusedParticipantGone { parent, .. } = proof {
                    let Some(result) = current.source.observation.focused_page_wait() else {
                        return Err(locate_error!(integrity()));
                    };
                    self.verify_focus_parent(&result.focus.participant)?;
                    if !revision.inputs.contains(parent) {
                        return Err(locate_error!(integrity()));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_report_participants(
        &mut self,
        report: &DiagnosticReport,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        row: &ExportedRecord,
        input: &DiagnosticInput,
        original: Option<&DiagnosticOriginalEvidence>,
    ) -> Result<()> {
        if let DiagnosticReport::OriginalObservation { observation, .. } = report {
            if !original.ok_or_else(|| locate_error!(integrity()))?.matches_episode(episode)
                || observation.capture_ref() != input.parent
                || !input.rows.iter().any(|entry| entry.reference == *observation && entry.row == *row)
                || !report.matches_observation(episode, source, row)
            {
                return Err(locate_error!(integrity()));
            }
            return Ok(());
        }
        report.verify_focused_rows(episode, source, &input.original_rows()).map_err(|_| locate_error!(integrity()))?;
        if let Some(required) =
            report.required_activity_evidence(source, &row.record).map_err(|_| locate_error!(integrity()))?
        {
            let parent = self.diagnostic_input(&required.activity.capture.observation_id, input.controller_version)?;
            if parent.parent != required.activity.capture_ref() {
                return Err(locate_error!(integrity()));
            }
            let frame = parent.activity_frame()?;
            let related = required.related.map(|reference| self.diagnostic_reference(reference)).transpose()?;
            required
                .verify(&frame, related.as_ref().map(|(source, row)| (source, &row.record)))
                .map_err(|_| locate_error!(integrity()))?;
        }
        Ok(())
    }

    fn validate_investigation_event(
        &mut self,
        event: &DiagnosticInvestigationEvent,
        input: &DiagnosticInput,
    ) -> Result<Option<CollectionDescription>> {
        if !event.is_valid() {
            return Err(locate_error!(integrity()));
        }
        self.verify_investigation_intent(&event.intent)?;
        if matches!(event.intent.focus, DiagnosticFocus::SourceRead { .. })
            && matches!(event.outcome, DiagnosticInvestigationOutcome::Captured { .. })
        {
            return self.validate_source_read_capture(event, input).map(Some);
        }
        if let Some(attempt) = &event.attempt {
            let owner = DiagnosticInvestigationLineage::from_intent(&event.intent)?;
            if attempt.manifest_sha256.is_some() {
                if self.attempt_receipt(&attempt.capture, Some(&owner))? != *attempt {
                    return Err(locate_error!(integrity()));
                }
            } else {
                // An allocation-only receipt preserves storage failure history without attesting damaged bytes.
                let capture = self.journal.capture(&attempt.capture.observation_id)?;
                if capture.identity != attempt.capture || !owner.matches_request(&capture.request) {
                    return Err(locate_error!(integrity()));
                }
            }
        }
        if let DiagnosticInvestigationOutcome::Captured { capture } = &event.outcome {
            let input = self.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
            if input.parent != *capture
                || !event.intent.matches_result_source(&input.source)
                || input
                    .investigation
                    .as_ref()
                    .is_none_or(|owner| !owner.matches_intent(&event.intent.focus, &event.intent))
            {
                return Err(locate_error!(integrity()));
            }
        }
        Ok(None)
    }
}

pub(super) fn checkpoint_parts(
    checkpoint: &DiagnosticCheckpoint,
    budget: &CollectionBudget,
) -> Result<Vec<DiagnosticCheckpointPart>> {
    let mut output = Vec::new();
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: checkpoint.controller_version,
        target: checkpoint.target.clone(),
        input: checkpoint.input.clone(),
        part: 0,
        parts: MAX_DIAGNOSTIC_EPISODES as u32,
        episodes: vec![],
    };
    // Reserve bounded envelope space; the actual ObservationFiles encoder still admits every final row.
    const ENVELOPE_ALLOWANCE_BYTES: usize = 2048;
    let limit =
        (budget.page_bytes as usize).checked_sub(ENVELOPE_ALLOWANCE_BYTES).ok_or_else(|| locate_error!(integrity()))?;
    for episode in &checkpoint.episodes {
        part.episodes.push(episode.clone());
        if serde_json::to_vec(&part).map_err(|_| locate_error!(integrity()))?.len() > limit {
            let last = part.episodes.pop().ok_or_else(|| locate_error!(integrity()))?;
            if part.episodes.is_empty() {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
            output.push(part);
            part = DiagnosticCheckpointPart {
                id: String::new(),
                controller_version: checkpoint.controller_version,
                target: checkpoint.target.clone(),
                input: checkpoint.input.clone(),
                part: output.len() as u32,
                parts: MAX_DIAGNOSTIC_EPISODES as u32,
                episodes: vec![last],
            };
            if serde_json::to_vec(&part).map_err(|_| locate_error!(integrity()))?.len() > limit {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
        }
    }
    output.push(part);
    let count = output.len() as u32;
    for part in &mut output {
        part.parts = count;
        part.id = part.expected_id()?;
    }
    Ok(output)
}

fn validate_new_episode(
    input: &DiagnosticInput,
    episode: &DiagnosticEpisode,
    original: Option<&ActivityFrameEvidence<'_>>,
    source_original: Option<&DiagnosticOriginalEvidence>,
) -> Result<()> {
    let row = input.rows.iter().find(|row| row.reference == episode.first).ok_or_else(|| locate_error!(integrity()))?;
    if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. })
        && (!source_original.ok_or_else(|| locate_error!(integrity()))?.starts_episode(episode)?
            || !episode.original_observation_matches(&input.source, &row.row.record))
    {
        return Err(locate_error!(integrity()));
    }
    if matches!(episode.signal, DiagnosticSignal::PageTaskWait { .. }) {
        let frame = original.ok_or_else(|| locate_error!(integrity()))?;
        let Some(page) = row.row.record.operational().and_then(|row| row.body.page_wait()) else {
            return Err(locate_error!(integrity()));
        };
        let DiagnosticFocusPlan::Ready(focus) =
            plan_page_task_holder_focus(&input.source, page, &row.reference, frame)?
        else {
            return Err(locate_error!(integrity()));
        };
        if !episode.matches_focus(&focus) || episode.scope != DiagnosticScope::from_source(frame.source())? {
            return Err(locate_error!(integrity()));
        }
    } else if episode.scope != DiagnosticScope::from_source(&input.source)? {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}
