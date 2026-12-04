mod planning;
use super::*;
use culprit_model::locate_error;
pub(super) use planning::qualify;
mod tasks;
mod writers;

pub(super) async fn follow_up(fact: &culprit_core::facts::MssqlFact, context: FollowUpContext<'_>) -> Result<FollowUp> {
    let FollowUpContext { outbox, input, policies, recovery, cancellation } = context;
    use culprit_core::facts::MssqlFact;
    match fact {
        MssqlFact::PageWaitWritersScope { .. } | MssqlFact::PageTaskHoldersScope { .. } => {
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
        MssqlFact::PageWaitTargetsScope { original_activity: Some(activity), .. } => {
            let Some(original) =
                tasks::resolve_original_activity(outbox, &input.connection, activity, recovery, cancellation).await?
            else {
                return Ok(FollowUp::WaitingForParent);
            };
            let update = tasks::analyze(input, &original, &chrono::Utc::now().to_rfc3339())?;
            return Ok(FollowUp::Analyzed(Box::new(update)));
        }
        MssqlFact::FocusedPageWaitScope { .. } => {}
        _ => return Ok(FollowUp::Standard),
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
        let Some(page) = native.row.record.operational().and_then(|row| row.body.page_wait()) else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        let participation =
            culprit_core::page_wait_blocking_participation(&input.source, page, &result.focus.participant, &frame)?;
        *blocking_contexts = participation.references().cloned().collect();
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

pub(super) fn long_running_population() -> RecipeSelector {
    RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks))
}
