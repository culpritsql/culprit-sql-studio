//! Await owned operations through cancellation; neither lifetime is abandoned.
use culprit_model::Result;
use std::future::Future;
use tokio_util::sync::CancellationToken;

/// Retain both operation owners through shutdown. Completion or failure stops new work and awaits
/// the other operation; the primary operation's native cancellation error takes priority.
pub fn with_background<T>(
    cancellation: &CancellationToken,
    source: impl Future<Output = Result<T>>,
    delivery: impl Future<Output = Result<()>>,
) -> impl Future<Output = Result<T>> {
    // Pin these long-lived operations before constructing the join future. A collector
    // nests several joins, so embedding both state machines at every level can exhaust
    // the polling thread's stack before it reaches its first recovery read.
    let mut source = Box::pin(source);
    let mut delivery = Box::pin(delivery);
    async move {
        let (source_result, delivery_result) = tokio::select! {
            result = &mut source => {
                cancellation.cancel();
                (result, delivery.await)
            },
            result = &mut delivery => {
                cancellation.cancel();
                (source.await, result)
            },
        };
        // Source cancellation uncertainty has priority; it must remain visible even if delivery also failed.
        let summary = source_result?;
        delivery_result?;
        Ok(summary)
    }
}
