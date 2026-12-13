//! Paired page questions authenticate their original Activity and page receipts before a later result is used.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_read::cancellation::CollectionCancellation;

pub(super) async fn verify_parents(
    outbox: &mut Outbox,
    connection: &str,
    capture: &culprit_core::telemetry::CollectionDescription,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CollectionCancellation,
) -> Result<bool> {
    let (page, parent) = match capture {
        capture if let Some(focus) = capture.page_wait_writer_focus() => {
            (&focus.page, &focus.waiter.participant.parent)
        }
        capture if let Some(focus) = capture.page_task_holder_focus() => (&focus.page, &focus.participant.parent),
        _ => return Err(locate_error!(DeliveryProblem::Integrity.error())),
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
    let matches = match capture {
        capture if let Some(focus) = capture.page_wait_writer_focus() => {
            focus.matches_page(&source, point, page) && focus.matches_activity_frame(&frame)
        }
        capture if let Some(focus) = capture.page_task_holder_focus() => {
            focus.matches_page(&source, point, page) && focus.matches_activity_frame(&frame)
        }
        _ => false,
    };
    if !matches {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(true)
}
