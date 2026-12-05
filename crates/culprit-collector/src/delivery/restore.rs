//! Rebuilds bounded delivery metadata from remote commits without querying a source database.
use super::journal::DeliveryJournal;
use super::journal::HydrationPriority;
use super::recovery::RecoveryStore;
use culprit_evidence::delivery::heads::{DiagnosticHead, DiagnosticHeadPage};
use culprit_evidence::delivery::recovery::RecoveryOrder;
use culprit_evidence::delivery::{range::RangeManifest, recovery::RecoveryPage};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticRestore;
use culprit_protocol::RangeDomain;
#[cfg(test)]
mod tests;

/// Advance the caller's durable cursor only after success. An interrupted page can be applied again safely.
pub async fn restore_page<D: RangeDomain + PartialEq>(
    journal: &DeliveryJournal,
    store: &dyn RecoveryStore<D>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<RecoveryPage<D>> {
    journal.bind_store(store.id()).await?;
    let page = store.recover(cursor, limit).await?;
    restore_ranges(journal, store, &page, limit).await?;
    Ok(page)
}

/// Cold startup restores only ranges that have not completed verified analytical publication.
pub async fn restore_pending_page<D: RangeDomain + PartialEq>(
    journal: &DeliveryJournal,
    store: &dyn RecoveryStore<D>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<RecoveryPage<D>> {
    journal.bind_store(store.id()).await?;
    let page = store.pending_ranges(cursor, limit, RecoveryOrder::OldestFirst).await?;
    restore_ranges(journal, store, &page, limit).await?;
    Ok(page)
}
async fn restore_ranges<D: RangeDomain + PartialEq>(
    journal: &DeliveryJournal,
    store: &dyn RecoveryStore<D>,
    page: &RecoveryPage<D>,
    limit: u32,
) -> Result<()> {
    if page.ranges.len() > limit as usize {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    for manifest in &page.ranges {
        let committed = culprit_evidence::delivery::recovery::reopen(store, &manifest.range_id).await?;
        if committed.manifest() != manifest {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        journal.restore(&committed, HydrationPriority::Historical).await?;
    }
    Ok(())
}

/// Restore the full working set before source activation; successful empty checkpoints are installed too.
pub async fn restore_diagnostics_page<'store, D: RangeDomain + PartialEq>(
    target: &mut impl DiagnosticRestore<dyn RecoveryStore<D> + 'store, DiagnosticHead, RangeManifest<D>>,
    store: &'store dyn RecoveryStore<D>,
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
pub async fn restore_diagnostic_inputs_page<'store, D: RangeDomain + PartialEq>(
    target: &mut impl DiagnosticRestore<dyn RecoveryStore<D> + 'store, DiagnosticHead, RangeManifest<D>>,
    store: &'store dyn RecoveryStore<D>,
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
