//! What an engine's answer is made from is here or in the archive. The engine checks it before the answer is used.
use super::*;
use culprit_core::telemetry::{ProvableHere, is_proven};
use culprit_protocol::own_focus::BuiltFrom;

/// The poll that `built` names, after its engine found in it, and in the later row if it names one, what `built` says.
/// `None` if one of them can't be read yet.
pub(super) async fn poll(
    outbox: &mut Outbox,
    connection: &str,
    built: &impl ProvableHere,
    from: &BuiltFrom<'_>,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Judged<Option<Box<DiagnosticInput>>> {
    let broken = || rule_broken!(DeliveryProblem::Integrity.error());
    let row = match from.selection.later_row() {
        Some(reference) => {
            let found = resolve_evidence(outbox, connection, reference, recovery, cancellation).await?;
            let Some(found) = found else { return Ok(None) };
            Some(found)
        }
        None => None,
    };
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let read = EvidenceRead { operation: "read-activity", connection, capture: &from.poll.capture, row: None };
    let Some(poll) = whole_input(outbox, read, &from.poll, recovery, cancellation).await? else { return Ok(None) };
    if poll.parent != from.poll || !poll.source.is_poll() {
        return Err(broken());
    }
    let row = row.as_ref().map(|(source, row)| (source, &row.record));
    if !is_proven(built, &poll.activity_frame()?, row)? {
        return Err(broken());
    }
    Ok(Some(poll))
}
