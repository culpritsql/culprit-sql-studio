//! Brings the diagnoses and their waiting inputs back from the archive without a question to a source database.
use super::recovery::RecoveryStore;
use culprit_evidence::delivery::heads::{DiagnosticHead, DiagnosticHeadPage};
use culprit_evidence::delivery::{range::RangeManifest, recovery::RecoveryPage};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticRestore;
use culprit_protocol::RangeDomain;

/// Restore the full working set before source activation; successful empty checkpoints are installed too.
pub async fn restore_diagnostics_page<D: RangeDomain + PartialEq, S: RecoveryStore<D> + ?Sized>(
    target: &mut impl DiagnosticRestore<S, DiagnosticHead, RangeManifest<D>>,
    store: &S,
    cursor: Option<&str>,
    limit: u32,
) -> Result<DiagnosticHeadPage> {
    if target.recovery_store_id() != Some(store.id()) {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    let page = store.diagnostic_heads(cursor, limit).await?;
    if page.heads.len() > limit as usize {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    for head in &page.heads {
        target.restore_head(store, head).await?;
    }
    Ok(page)
}
/// Published native inputs remain here until their first diagnostic checkpoint is durably committed.
/// The supplied logical label never authorizes or opens a source connection.
pub async fn restore_diagnostic_inputs_page<D: RangeDomain + PartialEq, S: RecoveryStore<D> + ?Sized>(
    target: &mut impl DiagnosticRestore<S, DiagnosticHead, RangeManifest<D>>,
    store: &S,
    cursor: Option<&str>,
    limit: u32,
) -> Result<RecoveryPage<D>> {
    if target.recovery_store_id() != Some(store.id()) {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    let page = store.pending_diagnostic_inputs(cursor, limit).await?;
    if page.ranges.len() > limit as usize {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    for manifest in &page.ranges {
        target.restore_original(store, manifest).await?;
    }
    Ok(page)
}
