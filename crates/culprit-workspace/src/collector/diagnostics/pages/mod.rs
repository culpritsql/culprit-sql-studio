use culprit_model::error_detail::DeliveryProblem;
mod planning;
use super::*;
use culprit_model::locate_error;
pub(super) use planning::qualify;
mod tasks;
mod writers;

pub(super) async fn follow_up(route: RetainedRoute<'_>, context: FollowUpContext<'_>) -> Result<FollowUp> {
    let FollowUpContext { outbox, input, policies, recovery, cancellation } = context;
    match route {
        RetainedRoute::VerifyParents => {
            return if writers::verify_parents(
                outbox,
                &input.connection,
                &input.source.observation,
                recovery,
                cancellation,
            )
            .await?
            {
                Ok(FollowUp::Standard)
            } else {
                Ok(FollowUp::WaitingForParent)
            };
        }
        RetainedRoute::AnalyzeTasks(activity) => {
            let Some(original) =
                tasks::resolve_original_activity(outbox, &input.connection, activity, recovery, cancellation).await?
            else {
                return Ok(FollowUp::WaitingForParent);
            };
            let update = tasks::analyze(input, &original, &chrono::Utc::now().to_rfc3339())?;
            return Ok(FollowUp::Analyzed(Box::new(update)));
        }
        RetainedRoute::AttachContext => {}
        RetainedRoute::QualifyQuestions => return Ok(FollowUp::Standard),
    }
    let mut update = super::analyze(input, &policies.for_input(input)?, &chrono::Utc::now().to_rfc3339())?;
    attach_page_contexts(outbox, input, &mut update).await?;
    Ok(FollowUp::Analyzed(Box::new(update)))
}

async fn attach_page_contexts(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
    update: &mut DiagnosticUpdate,
) -> Result<()> {
    let Some(result) = input.source.observation.focused_page_wait() else {
        return Ok(());
    };
    let original = outbox
        .diagnostic_input(&result.focus.participant.parent.capture.observation_id, input.controller_version)
        .await?;
    let frame = original.activity_frame()?;
    for revision in &mut update.revisions {
        let Some(DiagnosticReport::PageWait { observation, blocking_contexts }) = &mut revision.episode.report else {
            continue;
        };
        if observation.capture_ref() != input.parent {
            continue;
        }
        let native = input
            .rows
            .iter()
            .find(|row| row.reference == *observation)
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        *blocking_contexts = result.blocking_contexts_from_originals(&input.source, &native.row.record, &frame)?;
        for reference in blocking_contexts {
            if !revision.inputs.contains(reference) {
                revision.inputs.push(reference.clone());
            }
        }
        revision.id = revision.expected_id()?;
        if !revision.is_valid() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        if let Some(episode) = update.checkpoint.episodes.iter_mut().find(|episode| episode.id == revision.episode.id) {
            *episode = revision.episode.clone();
        }
    }
    Ok(())
}
