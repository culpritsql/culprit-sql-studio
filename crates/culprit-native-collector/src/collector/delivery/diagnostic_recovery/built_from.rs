//! What an engine's question is made from comes back from the archive, and the engine checks it as it did here.
use super::*;

/// Returns the poll that it was made from.
pub(super) async fn authenticate(
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    built: &impl ProvableHere,
    from: &BuiltFrom<'_>,
) -> Result<RecoveredDiagnosticInput> {
    let poll = whole_poll(store, contract, &from.poll).await?;
    let row = match from.selection.later_row() {
        Some(reference) => Some(load_diagnostic_evidence(store, reference).await?),
        None => None,
    };
    let rows = input_rows(&poll)?;
    let activity = activity_rows(&rows)?;
    let frame = ActivityFrameEvidence::new(&poll.range().manifest().source, &activity, true)?;
    if !is_proven(built, &frame, row.as_ref().map(|found| (found.source(), &found.record().record)))? {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.built_from.originals_show_it"));
    }
    Ok(poll)
}

async fn whole_poll(
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    capture: &DiagnosticCaptureRef,
) -> Result<RecoveredDiagnosticInput> {
    let poll = load_diagnostic_input(store, &range_id_for(contract, &capture.capture)?).await?;
    let manifest = poll.range().manifest();
    if capture_reference(manifest)? != *capture || !manifest.source.is_poll() {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.built_from.poll_matches"));
    }
    Ok(poll)
}
