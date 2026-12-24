mod planning;
use super::*;
pub(super) use planning::qualify;
mod tasks;
mod writers;

pub(super) async fn follow_up(route: RetainedRoute<'_>, context: FollowUpContext<'_>) -> Result<FollowUp> {
    let FollowUpContext { outbox, input, policies, recovery, cancellation } = context;
    let parent;
    let activity = match route {
        RetainedRoute::VerifyParents => {
            return if writers::verify_parents(outbox, &input.connection, &input.source, recovery, cancellation).await? {
                Ok(FollowUp::Standard)
            } else {
                Ok(FollowUp::WaitingForParent)
            };
        }
        RetainedRoute::PairedActivity(activity) => activity,
        RetainedRoute::AttachContext(owner) => {
            parent = owner.capture_ref();
            &parent
        }
        RetainedRoute::QualifyQuestions => return Ok(FollowUp::Standard),
    };
    let Some(original) =
        tasks::resolve_original_activity(outbox, &input.connection, activity, recovery, cancellation).await?
    else {
        return Ok(FollowUp::WaitingForParent);
    };
    let frame = original.activity_frame()?;
    let now = culprit_collector::clock::now().to_rfc3339();
    Ok(FollowUp::Analyzed(Box::new(super::analyze(input, &policies.for_input(input)?, &now, Some(&frame)))))
}
