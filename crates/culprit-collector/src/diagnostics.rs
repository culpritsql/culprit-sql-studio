//! Bounded diagnostic queue processing over the host-supplied diagnostic domain.
use culprit_model::{Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::collector_diagnostics::{DiagnosticDomain, DiagnosticQueue};
use culprit_read::cancellation::CollectionCancellation;

/// Minimum native observation gap before focused diagnostic continuation work is admitted again.
pub const FOCUSED_COOLDOWN_SECONDS: u32 = 60;

/// Process a bounded queue prefix inside the host's existing turn. Cancellation stops between atomic commits.
pub async fn analyze_pending_in<D: DiagnosticDomain>(
    queue: &mut (impl DiagnosticQueue<D> + Send),
    cancellation: &CollectionCancellation,
    limit: u32,
) -> Result<u32> {
    if limit == 0 || limit > D::MAX_INPUTS {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut processed = 0;
    while processed < limit && !cancellation.is_cancelled() {
        let Some(input) = queue.next(D::CONTROLLER_VERSION).await? else {
            break;
        };
        if !Box::pin(queue.process(Box::new(input))).await? {
            break;
        }
        processed += 1;
    }
    Ok(processed)
}

/// Drain sealed inputs inside an existing host turn. Each batch is bounded and yields; no source is opened.
pub async fn drain_pending_in<D: DiagnosticDomain>(
    queue: &mut (impl DiagnosticQueue<D> + Send),
    cancellation: &CollectionCancellation,
) -> Result<()> {
    while !cancellation.is_cancelled() {
        if analyze_pending_in::<D>(queue, cancellation, D::MAX_INPUTS).await? < D::MAX_INPUTS {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}
