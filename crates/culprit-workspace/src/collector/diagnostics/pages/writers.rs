//! Paired page questions authenticate their original Activity and page receipts before a later result is used.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_read::cancellation::CollectionCancellation;

pub(super) async fn verify_parents(
    outbox: &mut Outbox,
    connection: &str,
    observation: &SourceObservation,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CollectionCancellation,
) -> Result<bool> {
    let (page, parent) = match observation {
        observation if let Some(focus) = observation.page_wait_writer_focus() => {
            (&focus.page, &focus.waiter.participant.parent)
        }
        observation if let Some(focus) = observation.page_task_holder_focus() => {
            (&focus.page, &focus.participant.parent)
        }
        _ => return Ok(true),
    };
    let Some((source, row)) = resolve_evidence(outbox, connection, page, recovery, cancellation).await? else {
        return Ok(false);
    };
    let Some(point) = row.record.operational().and_then(|row| row.body.page_wait()) else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let Some(original) =
        tasks::resolve_original_activity(outbox, connection, &parent.capture_ref(), recovery, cancellation).await?
    else {
        return Ok(false);
    };
    let frame = original.activity_frame()?;
    let matches = match observation {
        observation if let Some(focus) = observation.page_wait_writer_focus() => {
            focus.matches_page(&source, point, page) && focus.matches_activity_frame(&frame)
        }
        observation if let Some(focus) = observation.page_task_holder_focus() => {
            focus.matches_page(&source, point, page) && focus.matches_activity_frame(&frame)
        }
        _ => false,
    };
    if !matches {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(true)
}
