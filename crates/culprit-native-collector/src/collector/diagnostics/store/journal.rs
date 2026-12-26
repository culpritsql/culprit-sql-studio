use super::*;
#[cfg(test)]
pub(crate) use crate::collector::outbox::repository::is_pinned;
pub(crate) use crate::collector::outbox::repository::pin;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{
    DiagnosisRefusal, DiagnosticCaptureRef,
    collector_diagnostics::{CheckedTransition, IncidentViolation, UpdateViolation},
    diagnostic_revision::{OriginalSpan, RevisionSignal, TransitionViolation},
};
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
        manifest_sha256: validated.manifest_sha.clone().into(),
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
                revision: capture.identity.revision.as_ref(),
                version: DIAGNOSTIC_CONTROLLER_VERSION,
                parent_json: &parent_json,
                source_json: &source_json,
                connection: &capture.connection,
                investigation: investigation.as_deref(),
            },
            capture.binding.as_ref().map(|_| validated.manifest_bytes.as_slice()),
        )?;
        if let Some(intent) = investigation_intent(source, validated.manifest.investigation.as_ref())? {
            if let Some(owner) = &intent.shared_owner {
                pin(tx, &format!("focus:{}", capture.identity.observation_id), &owner.capture.observation_id)?;
            } else if intent.native_execution().is_some() {
                super::focus_pins::pin_source_read_result(tx, intent, &capture.identity)?;
            }
        }
    } else if capture.request.focus().is_some() {
        // A manual shared result has no controller step to consume it. Keep its original parent until this
        // immutable native result is archived, using the existing archive-owned pin release.
        let id = &capture.identity.observation_id;
        capture_journal::pins::transfer(tx, &format!("focus:{id}"), &capture_journal::pins::derived_owner(id))?;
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
    let current = current.as_ref().map(|(_, checkpoint)| checkpoint);
    let transition = validate_transition(current, &update).map_err(culprit_model::Error::from)?;
    let head_owner = stored::head_owner(&scope);
    capture_journal::unpin_owner(tx, &head_owner)?;
    checkpoint.visit_episode_captures(|observation| pin(tx, &head_owner, observation))?;
    pin(tx, &head_owner, &capture.identity.observation_id)?;
    let result = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone().into(),
        source_scope_id: validated.range()?.scope_id,
    };
    stored::replace_checkpoint(tx, &scope, checkpoint, &result)?;
    super::original_history::record_original_groups(tx, &capture.identity, &update.revisions)?;
    let derived_owner = capture_journal::pins::derived_owner(&capture.identity.observation_id);
    capture_journal::pins::transfer(tx, &stored::history_owner(&input_id), &derived_owner)?;
    for id in transition.capture_ids() {
        pin(tx, &derived_owner, id)?;
    }
    capture_journal::pins::transfer(tx, &format!("focus:{input_id}"), &derived_owner)?;
    let broken_rule = broken_answer(validated.manifest.description.as_ref());
    let is_first = !stored::acknowledged(tx, &input_id, checkpoint.controller_version)?;
    stored::complete_step(tx, &input_id, checkpoint.controller_version, &result, broken_rule)?;
    let openings = update.revisions.iter().map(|revision| revision.episode.opened_in());
    stored::opened_incidents(tx, openings.map(|opened| opened.capture.observation_id.as_str()))?;
    follow_cases(tx, &scope, &update)?;
    if is_first && is_history_read(tx, &input_id)? {
        stored::add_later_read(tx, &scope, &input_id, &update.analyzed_at)?;
    }
    super::retirement::compact(tx)
}

/// The rule that the answer broke which this diagnosis was about.
fn broken_answer(diagnosis: Option<&CollectionDescription>) -> Option<&str> {
    let SourceObservation::Diagnostics(diagnosis) = &diagnosis?.observation else { return None };
    diagnosis.refusals.iter().find_map(|refusal| match refusal {
        DiagnosisRefusal::Answer { rule } => Some(rule.as_deref().unwrap_or_default()),
        _ => None,
    })
}

fn is_history_read(tx: &CaptureTx<'_>, input_id: &str) -> Result<bool> {
    let input = stored::contents(tx, input_id)?.ok_or_else(|| locate_error!(integrity()))?;
    Ok(decode::<CollectionDescription>(&input.source)?.query_history().is_some())
}

/// A later read of the query history can say more about the incidents of this step.
fn follow_cases(tx: &CaptureTx<'_>, scope: &str, update: &DiagnosticUpdate) -> Result<()> {
    let open = update.checkpoint.episodes.iter().map(|episode| episode.id.as_str()).collect();
    let steps: Vec<_> = update
        .revisions
        .iter()
        .map(|revision| &revision.episode)
        // The history itself has recorded these, so it already said what it knows.
        .filter(|episode| !matches!(episode.signal.original_span(), Some(OriginalSpan::Historical)))
        .map(|episode| {
            Ok(stored::CaseStep {
                incident: &episode.id,
                revision: episode.revision,
                over: (!episode.retained_in_checkpoint()).then_some(episode),
                server: episode.scope.partition.member().map(|server| server.telemetry_id()).transpose()?,
            })
        })
        .collect::<Result<_>>()?;
    stored::follow_cases(tx, scope, &open, &steps, &update.analyzed_at)
}

pub(super) fn validate_transition<'a>(
    previous_checkpoint: Option<&'a DiagnosticCheckpoint>,
    update: &'a DiagnosticUpdate,
) -> std::result::Result<CheckedTransition<'a, DiagnosticEpisode>, Unfit> {
    if culprit_model::serialization::json_size(&update.checkpoint, MAX_CHECKPOINT_BYTES).is_err() {
        return Err(Unfit::Diagnosis(locate_error!(integrity())));
    }
    let broken = |violation| match violation {
        IncidentViolation::Transition(TransitionViolation::PreviousRevision) => {
            locate_error!(DeliveryProblem::Conflict.error())
        }
        IncidentViolation::Transition(_) | IncidentViolation::Revision => locate_error!(integrity()),
    };
    update.checked_transition(previous_checkpoint).map_err(|violation| match violation {
        UpdateViolation::Checkpoint | UpdateViolation::History => Unfit::Diagnosis(locate_error!(integrity())),
        UpdateViolation::Incidents(refused) => {
            let refused =
                refused.into_iter().map(|(incident, violation)| (incident, StepRefused::Rule(broken(violation))));
            Unfit::Incidents(refused.collect())
        }
    })
}
