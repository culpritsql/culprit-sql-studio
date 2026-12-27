//! A fixture deadline cancels native admission, then joins the source owner instead of dropping its future.
use std::{future::Future, time::Duration};
use tokio_util::sync::CancellationToken;

pub struct Completion<T> {
    pub value: T,
    pub deadline_reached: bool,
}

pub async fn finish<T>(
    timeout: Duration,
    cancellation: &CancellationToken,
    body: impl Future<Output = T>,
) -> Completion<T> {
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::pin!(body);
    tokio::select! {
        biased;
        value=&mut body=>{
            let deadline_reached=tokio::time::Instant::now()>=deadline;
            if deadline_reached { cancellation.cancel(); }
            Completion{value,deadline_reached}
        },
        _=tokio::time::sleep_until(deadline)=>{
            cancellation.cancel();
            Completion{value:body.await,deadline_reached:true}
        }
    }
}

/// Admission never polls a new fixture dispatch after cancellation. Started work keeps its original owner.
pub fn require_active(cancellation: &CancellationToken) -> culprit_model::Result<()> {
    if cancellation.is_cancelled() { Err(culprit_protocol::CollectionStop::Cancelled.error()) } else { Ok(()) }
}
pub async fn admitted<T>(
    cancellation: &CancellationToken,
    work: impl Future<Output = culprit_model::Result<T>>,
) -> culprit_model::Result<T> {
    require_active(cancellation)?;
    work.await
}

/// How long to leave a wait alone before the server is asked again. `None` once its own clock shows the whole `limit`.
pub fn left_of(limit: Duration, waited_ms: Option<i64>) -> Option<Duration> {
    let Some(waited) = waited_ms else { return Some(Duration::from_millis(25)) };
    let left = limit.saturating_sub(Duration::from_millis(waited.try_into().unwrap_or(0)));
    (!left.is_zero()).then_some(left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::CollectionStop;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn a_case_deadline_waits_for_owned_shutdown_and_preserves_unconfirmed_result() {
        let cancellation = CancellationToken::new();
        let native = cancellation.clone();
        let (started, waiting) = oneshot::channel();
        let (release, shutdown) = oneshot::channel();
        let task = tokio::spawn(async move {
            finish(Duration::ZERO, &cancellation, async move {
                native.cancelled().await;
                started.send(()).unwrap();
                shutdown.await.unwrap();
                Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
            })
            .await
        });
        waiting.await.unwrap();
        assert!(!task.is_finished(), "elapsed case time cannot release an unsettled native owner");
        release.send(()).unwrap();
        let completed = task.await.unwrap();
        assert!(completed.deadline_reached);
        assert_eq!(CollectionStop::from_error(&completed.value.unwrap_err()), CollectionStop::CancellationUnconfirmed);
    }

    #[tokio::test]
    async fn a_completed_case_does_not_cancel_later_owned_cleanup() {
        let cancellation = CancellationToken::new();
        let completed = finish(Duration::from_secs(10), &cancellation, async { 42 }).await;
        assert_eq!(completed.value, 42);
        assert!(!completed.deadline_reached);
        assert!(!cancellation.is_cancelled());
    }
    #[tokio::test]
    async fn a_ready_body_cannot_clear_an_already_reached_case_deadline() {
        let cancellation = CancellationToken::new();
        let completed = finish(Duration::ZERO, &cancellation, async { 42 }).await;
        assert_eq!(completed.value, 42, "the completed owner's result is retained");
        assert!(completed.deadline_reached, "body-ready and deadline-ready must not accept an elapsed case");
        assert!(cancellation.is_cancelled());
    }
    #[tokio::test]
    async fn cancelled_fixture_admission_starts_no_followup_and_retains_the_started_owner_result() {
        let cancellation = CancellationToken::new();
        let (started, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let owner = admitted(&cancellation, async {
            started.send(()).unwrap();
            released.await.unwrap();
            Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
        });
        let cancel = async {
            observed.await.unwrap();
            cancellation.cancel();
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(owner, cancel);
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::CancellationUnconfirmed);
        let polled = std::sync::atomic::AtomicBool::new(false);
        let result = admitted(&cancellation, async {
            polled.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .await;
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::Cancelled);
        assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn only_the_servers_own_time_ends_a_wait() {
        let limit = Duration::from_secs(1);
        for (waited, left) in [(None, Some(25)), (Some(0), Some(1_000)), (Some(999), Some(1)), (Some(1_000), None)] {
            assert_eq!(left_of(limit, waited), left.map(Duration::from_millis), "{waited:?}");
        }
        assert_eq!(left_of(limit, Some(-5)), Some(limit), "a clock that was set back shows no time");
    }
}
