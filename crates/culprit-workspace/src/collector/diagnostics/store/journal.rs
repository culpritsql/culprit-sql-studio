use super::*;
#[cfg(test)]
pub(crate) use crate::collector::outbox::repository::is_pinned;
pub(crate) use crate::collector::outbox::repository::pin;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DIAGNOSTIC_EPISODES};
#[cfg(test)]
pub(super) use stored::input_bytes;

#[cfg(test)]
pub(crate) use stored::charged_bytes;

pub(crate) fn prepare_commit(
    tx: &CaptureTx<'_>,
    capture: &capture_journal::Capture,
    validated: &ValidatedCapture,
) -> Result<()> {
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let parent = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    if eligible_manifest(source, validated.manifest.investigation.as_ref(), &validated.manifest.references)? {
        let investigation = encode_investigation(validated.manifest.investigation.as_ref())?;
        let parent_json = encode(&parent)?;
        let source_json = encode(source)?;
        stored::enroll_input(
            tx,
            stored::NewInput {
                observation_id: &capture.identity.observation_id,
                version: DIAGNOSTIC_CONTROLLER_VERSION,
                parent_json: &parent_json,
                source_json: &source_json,
                connection: &capture.connection,
                investigation: investigation.as_deref(),
            },
        )?;
        if let Some(intent) = investigation_intent(source, validated.manifest.investigation.as_ref())? {
            match &intent.execution {
                DiagnosticExecutionBinding::Shared { owner } => {
                    pin(tx, &format!("focus:{}", capture.identity.observation_id), &owner.capture.observation_id)?;
                }
                DiagnosticExecutionBinding::NativeRead { .. } => {
                    super::focus_pins::pin_source_read_result(tx, &intent, &capture.identity)?;
                }
                DiagnosticExecutionBinding::Database => (),
            }
        }
    } else if capture.request.focus().is_some() {
        // A manual shared result has no controller step to consume it. Keep its original parent until this
        // immutable native result is archived, using the existing archive-owned pin release.
        let id = &capture.identity.observation_id;
        capture_journal::pins::transfer(tx, &format!("focus:{id}"), &format!("derived:{id}"))?;
    }
    if capture.request.collection() == TelemetryCollection::Diagnostics {
        complete_step(tx, capture, validated)?;
    }
    Ok(())
}

fn complete_step(tx: &CaptureTx<'_>, capture: &capture_journal::Capture, validated: &ValidatedCapture) -> Result<()> {
    let stored::PendingStep { input_id, scope, expected, update, update_digest } =
        stored::pending_step(tx, &capture.identity.observation_id)?;
    let update: DiagnosticUpdate = decode(&update)?;
    let checkpoint = validated.diagnostic_checkpoint.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    if checkpoint != &update.checkpoint
        || validated.diagnostic_revisions != update.revisions
        || replay_digest(&update)? != update_digest
    {
        return Err(locate_error!(integrity()));
    }
    let current = stored::saved_checkpoint::<DiagnosticEpisode>(tx, &scope)?;
    if current.as_ref().map(|(receipt, _)| &receipt.capture.observation_id) != expected.as_ref() {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    validate_transition(current.as_ref().map(|(_, checkpoint)| checkpoint), &update)?;
    let head_owner = format!("head:{scope}");
    capture_journal::unpin_owner(tx, &head_owner)?;
    checkpoint.visit_episode_captures(|observation| pin(tx, &head_owner, observation))?;
    pin(tx, &head_owner, &capture.identity.observation_id)?;
    let result = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: validated.range()?.scope_id,
    };
    stored::replace_checkpoint(tx, &scope, checkpoint, &result)?;
    super::original_history::record_original_groups(tx, &capture.identity, &update.revisions)?;
    let derived_owner = format!("derived:{}", capture.identity.observation_id);
    capture_journal::pins::transfer(tx, &format!("original-history:{input_id}"), &derived_owner)?;
    for revision in &update.revisions {
        for reference in [&revision.episode.first, &revision.episode.latest]
            .into_iter()
            .chain(revision.episode.peak.iter())
            .chain(revision.episode.report.iter().flat_map(DiagnosticReport::references))
        {
            pin(tx, &derived_owner, &reference.capture.observation_id)?;
        }
    }
    for reference in update.revisions.iter().flat_map(|revision| &revision.inputs) {
        pin(tx, &derived_owner, &reference.capture.observation_id)?;
    }
    for result in update.revisions.iter().flat_map(|revision| revision.episode.source_read_captures()) {
        pin(tx, &derived_owner, &result.capture.observation_id)?;
    }
    capture_journal::pins::transfer(tx, &format!("focus:{input_id}"), &derived_owner)?;
    stored::complete_step(tx, &input_id, checkpoint.controller_version, &result)?;
    super::retirement::compact(tx)
}

pub(super) fn validate_transition(
    previous_checkpoint: Option<&DiagnosticCheckpoint>,
    update: &DiagnosticUpdate,
) -> Result<()> {
    if !update.checkpoint.is_valid()
        || update.revisions.len() > MAX_DIAGNOSTIC_EPISODES
        || encode(&update.checkpoint)?.len() > MAX_CHECKPOINT_BYTES
    {
        return Err(locate_error!(integrity()));
    }
    let mut previous: BTreeMap<_, _> = previous_checkpoint
        .into_iter()
        .flat_map(|checkpoint| &checkpoint.episodes)
        .map(|episode| (episode.id.as_str(), episode))
        .collect();
    for episode in &update.historical_episodes {
        if !episode.is_valid()
            || episode.original_group_key()?.is_none()
            || episode.retained_in_checkpoint()
            || !update.revisions.iter().any(|revision| {
                revision.episode.id == episode.id && revision.previous_revision.as_ref() == Some(&episode.revision)
            })
        {
            return Err(locate_error!(integrity()));
        }
        match previous.get(episode.id.as_str()).copied() {
            Some(current) if current != episode => return Err(locate_error!(DeliveryProblem::Conflict.error())),
            Some(_) => (),
            None => {
                previous.insert(episode.id.as_str(), episode);
            }
        }
    }
    let mut changed = BTreeSet::new();
    for revision in &update.revisions {
        if !revision.is_valid()
            || revision.controller_version != update.checkpoint.controller_version
            || !changed.insert(&revision.episode.id)
        {
            return Err(locate_error!(integrity()));
        }
        let prior = previous.get(revision.episode.id.as_str()).copied();
        revision.check_predecessor(prior).map_err(|error| match error {
            culprit_protocol::diagnostic_revision::TransitionViolation::PreviousRevision => {
                locate_error!(DeliveryProblem::Conflict.error())
            }
            _ => locate_error!(integrity()),
        })?;
        if revision.episode.retained_in_checkpoint() {
            previous.insert(revision.episode.id.as_str(), &revision.episode);
        } else {
            previous.remove(revision.episode.id.as_str());
        }
    }
    let next: BTreeMap<_, _> =
        update.checkpoint.episodes.iter().map(|episode| (episode.id.as_str(), episode)).collect();
    if previous != next {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

/// The same authenticated prior inventory applies to active checkpoints and reconciled terminal history.
pub(super) fn episode_references(episode: &DiagnosticEpisode) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
    [&episode.first, &episode.latest]
        .into_iter()
        .chain(episode.peak.iter())
        .chain(episode.signal.references())
        .chain(episode.recovery.as_ref().and_then(DiagnosticRecoveryProof::observation))
        .chain(episode.report.iter().flat_map(DiagnosticReport::references))
        .chain(episode.source_reads.iter().flat_map(|stage| {
            let answer = match &stage.state {
                SourceReadStageState::Answered { answer } => Some(answer.as_ref()),
                _ => None,
            };
            stage.focus.references().chain(answer.into_iter().flat_map(SourceReadAnswer::references))
        }))
}
