//! Cold verification reloads the exact paired original captures, never a current baseline or native reader.

use super::*;
use culprit_core::evidence::NativeRange;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticEvidenceRef;

pub(super) async fn authenticate_episode(
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    episode: &DiagnosticEpisode,
) -> Result<()> {
    let Some(point) = episode.signal.task_point() else {
        return Err(locate_error!(invalid(), "delivery.diagnostic_task_holder.episode.signal_variant"));
    };
    let (original, recovered) = originals(store, contract, point.parent, point.page).await?;
    let page_source = recovered.source();
    if !matches!(page_source.page_wait_targets().and_then(|capture| capture.original_activity), Some(activity) if *activity == point.parent.capture_ref()
    ) {
        return Err(locate_error!(invalid(), "delivery.diagnostic_task_holder.episode.original_activity_matches"));
    }
    let rows = input_rows(&original)?;
    let activity = activity_rows(&rows)?;
    let frame = ActivityFrameEvidence::new(&original.range().manifest().source, &activity, true)?;
    let DiagnosticFocusPlan::Ready(focus) =
        plan_page_task_holder_focus(page_source, &recovered.record().record, point.page, &frame)?
    else {
        return Err(locate_error!(invalid(), "delivery.diagnostic_task_holder.episode.focus_available"));
    };
    if !episode.matches_focus(&focus) || episode.scope != frame.source().diagnostic_scope()? {
        return Err(locate_error!(invalid(), "delivery.diagnostic_task_holder.episode.focus_and_scope_match"));
    }
    Ok(())
}

async fn originals(
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    parent: &DiagnosticEvidenceRef,
    page: &DiagnosticEvidenceRef,
) -> Result<(RecoveredDiagnosticInput, RecoveredDiagnosticEvidence)> {
    let original = built_from::whole_poll(store, contract, &parent.capture_ref()).await?;
    let recovered = load_diagnostic_evidence(store, page).await?;
    let Some(original_activity) = recovered.source().page_wait_targets() else {
        return Err(locate_error!(invalid(), "delivery.diagnostic_task_holder.originals.page_wait_capture_present"));
    };
    if original_activity.original_activity.is_some_and(|activity| *activity != parent.capture_ref()) {
        return Err(locate_error!(invalid(), "delivery.diagnostic_task_holder.originals.activity_binding_matches"));
    }
    Ok((original, recovered))
}
