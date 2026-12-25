//! Let a request reach its own end, or stop it and give its reply a moment to arrive.
use culprit_protocol::CollectionStop;
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::sync::oneshot;

pub const DRAIN_GRACE: Duration = Duration::from_millis(250);
// A response already delivering rows can span several network packets. Preserve
// the decoder long enough to finish the current stream before asking the server to stop.
// Drain plus acknowledgement must fit the time that the collector gives a source to close.
pub const STREAMING_DRAIN_GRACE: Duration = Duration::from_millis(750);

/// How a request ended that had a limit and a caller who could leave.
pub enum Ended<T> {
    Itself(T),
    /// Stopped before anything was sent.
    Unsent(CollectionStop),
    /// Stopped while it ran. The reply can still have reached its end in the time it was given.
    Stopped(CollectionStop, Option<T>),
}

/// Run `request` until it ends, `limit` is over or `cancelled` says that its caller has gone. `stopping` tells the
/// request to send nothing more, and answers whether rows have already arrived.
pub async fn until_ended<T>(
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
    // Keep the existing decoder alive briefly: dropping it mid-token can desynchronize the driver and keep the
    // server's confirmation from being read.
    let grace = if stopping() { STREAMING_DRAIN_GRACE } else { DRAIN_GRACE };
    Ended::Stopped(reason, tokio::time::timeout(grace, &mut reply).await.ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Instant, sleep};

    const LIMIT: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_request_that_ends_in_time_is_never_stopped() {
        let (_caller, mut cancelled) = oneshot::channel();
        let request = async {
            sleep(LIMIT / 2).await;
            7
        };
        let ended = until_ended(request, LIMIT, &mut cancelled, || panic!("it ended by itself")).await;
        assert!(matches!(ended, Ended::Itself(7)));
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_sent_for_a_caller_who_has_already_gone_or_without_any_time() {
        for (gone, limit, expected) in
            [(true, LIMIT, CollectionStop::Cancelled), (false, Duration::ZERO, CollectionStop::TimedOut)]
        {
            let (caller, mut cancelled) = oneshot::channel();
            let caller = (!gone).then_some(caller);
            let request = async { panic!("it must not start") };
            let ended = until_ended::<()>(request, limit, &mut cancelled, || panic!("nothing to stop")).await;
            assert!(matches!(ended, Ended::Unsent(reason) if reason == expected));
            drop(caller);
        }
    }

    /// The request runs for longer than its caller waits, by `late`.
    async fn stopped(caller_leaves: bool, rows: bool, late: Duration) -> (CollectionStop, Option<i32>) {
        let (caller, mut cancelled) = oneshot::channel();
        let left = if caller_leaves { LIMIT / 2 } else { LIMIT };
        tokio::spawn(async move {
            sleep(if caller_leaves { LIMIT / 2 } else { 2 * LIMIT }).await;
            drop(caller);
        });
        let request = async {
            sleep(left + late).await;
            7
        };
        let started = Instant::now();
        let ended = until_ended(request, LIMIT, &mut cancelled, || rows).await;
        let grace = if rows { STREAMING_DRAIN_GRACE } else { DRAIN_GRACE };
        assert_eq!(started.elapsed(), left + late.min(grace));
        let Ended::Stopped(reason, reply) = ended else { panic!("it was stopped while it ran") };
        (reason, reply)
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_request_keeps_its_reader_for_a_moment() {
        const SOON: Duration = Duration::from_millis(1);
        for (caller_leaves, reason) in [(true, CollectionStop::Cancelled), (false, CollectionStop::TimedOut)] {
            for (rows, grace) in [(false, DRAIN_GRACE), (true, STREAMING_DRAIN_GRACE)] {
                assert_eq!(stopped(caller_leaves, rows, grace - SOON).await, (reason, Some(7)));
                assert_eq!(stopped(caller_leaves, rows, grace + SOON).await, (reason, None));
            }
        }
    }
}
