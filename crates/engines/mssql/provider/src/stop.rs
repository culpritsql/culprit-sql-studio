//! Let a request reach its own end, or stop it and prove that nothing runs any more.
use crate::conn::MsClient;
use culprit_model::limits::STOP_CONFIRMATION_TIMEOUT;
use culprit_protocol::CollectionStop;
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::sync::oneshot;

pub(crate) const DRAIN_GRACE: Duration = Duration::from_millis(250);
// A response already delivering rows can span several network packets. Preserve
// the decoder long enough to finish the current stream before sending Attention.
// Drain plus acknowledgement must fit the time that the collector gives a source to close.
pub(crate) const STREAMING_DRAIN_GRACE: Duration = Duration::from_millis(750);

/// How a request ended that had a limit and a caller who could leave.
pub(crate) enum Ended<T> {
    Itself(T),
    /// Stopped before anything was sent.
    Unsent(CollectionStop),
    /// Stopped while it ran. The reply can still have reached its end in the time it was given.
    Stopped(CollectionStop, Option<T>),
}

/// Run `request` until it ends, `limit` is over or `cancelled` says that its caller has gone. `stopping` tells the
/// request to send nothing more, and answers whether rows have already arrived.
pub(crate) async fn until_ended<T>(
    request: impl Future<Output = T>,
    limit: Duration,
    cancelled: &mut oneshot::Receiver<()>,
    stopping: impl FnOnce() -> bool,
) -> Ended<T> {
    let sent = AtomicBool::new(false);
    tokio::pin!(request);
    let reply = std::future::poll_fn(|context| {
        sent.store(true, Ordering::Relaxed);
        request.as_mut().poll(context)
    });
    tokio::pin!(reply);
    let reason = tokio::select! {
        biased;
        _ = cancelled => CollectionStop::Cancelled,
        _ = tokio::time::sleep(limit) => CollectionStop::TimedOut,
        result = &mut reply => return Ended::Itself(result),
    };
    if !sent.load(Ordering::Relaxed) {
        return Ended::Unsent(reason);
    }
    // Keep the existing decoder alive briefly: dropping it mid-token can desynchronize the driver and prevent
    // Attention acknowledgement.
    let grace = if stopping() { STREAMING_DRAIN_GRACE } else { DRAIN_GRACE };
    Ended::Stopped(reason, tokio::time::timeout(grace, &mut reply).await.ok())
}

/// Ask SQL Server to stop whatever this session runs. DONE_ATTN may be in a separate message. Only a positive
/// acknowledgement proves native shutdown. A timeout, protocol error or closed socket does not.
pub(crate) async fn confirmed(client: &mut MsClient) -> bool {
    let acknowledgement = tokio::time::timeout(STOP_CONFIRMATION_TIMEOUT, client.cancel_query()).await;
    #[cfg(test)]
    match &acknowledgement {
        Ok(Err(error)) => eprintln!("Native cancellation acknowledgement failed: {error}"),
        Err(_) => {
            eprintln!("Native cancellation acknowledgement exceeded its bounded deadline")
        }
        _ => {}
    }
    matches!(acknowledgement, Ok(Ok(())))
}
