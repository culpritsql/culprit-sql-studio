//! Somebody who no longer wants a read, but stays until its server has answered for it.
//!
//! Dropping a read leaves nobody who could wait for the proof that it has ended, so its provider stays closed. A person who
//! cancels a connection test or a preview asks it to stop instead, and the engine's own answer decides what is left.
use std::{future::Future, sync::Arc};
use tokio::sync::{oneshot, watch};

tokio::task_local! { static CALLER: Caller; }

#[derive(Clone)]
struct Caller {
    asks_to_stop: watch::Receiver<bool>,
    unanswered: Arc<watch::Sender<usize>>,
}

/// Do `work`, but only as long as it's wanted. Once `asked` returns, everything in it that waits for a server hears of
/// that and ends soon. The work is dropped, and there is no result, as soon as no [`Unanswered`] read is left in it.
pub async fn stoppable<T>(asked: impl Future<Output = ()>, work: impl Future<Output = T>) -> Option<T> {
    let (ask, asks_to_stop) = watch::channel(false);
    let (unanswered, mut left) = watch::channel(0);
    let work = CALLER.scope(Caller { asks_to_stop, unanswered: Arc::new(unanswered) }, work);
    tokio::pin!(work);
    tokio::select! {
        biased;
        result = &mut work => return Some(result),
        () = asked => { ask.send_replace(true); }
    }
    tokio::select! {
        biased;
        result = &mut work => Some(result),
        _ = left.wait_for(|unanswered| *unanswered == 0) => None,
    }
}

/// Returns once the caller of this work has asked it to stop. It never does if nobody can ask.
pub async fn stop_asked() {
    if let Ok(mut asks_to_stop) = CALLER.try_with(|caller| caller.asks_to_stop.clone())
        && asks_to_stop.wait_for(|asked| *asked).await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

/// A read that its server may have to answer for. A caller who no longer wants it waits until this is gone.
#[must_use = "the caller waits only as long as this is held"]
pub struct Unanswered(Option<Caller>);

impl Unanswered {
    pub fn begin() -> Self {
        let caller = CALLER.try_with(Clone::clone).ok();
        if let Some(caller) = &caller {
            caller.unanswered.send_modify(|unanswered| *unanswered += 1);
        }
        Self(caller)
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(caller) = &self.0 {
            caller.unanswered.send_modify(|unanswered| *unanswered -= 1);
        }
    }
}

/// Wait for the task that owns a connection. It stops its statement once `owner` is gone, and only it knows whether the
/// server has confirmed the end. So a caller who asks for a stop still gets its answer.
pub async fn until_settled<T>(task: impl Future<Output = T>, owner: oneshot::Sender<()>) -> T {
    tokio::pin!(task);
    tokio::select! {
        biased;
        result = &mut task => return result,
        () = stop_asked() => drop(owner),
    }
    task.await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::sleep;

    /// Ends by itself after a minute, or a second after its caller has gone.
    async fn statement() -> &'static str {
        let (owner, mut gone) = oneshot::channel();
        let task = tokio::spawn(async move {
            tokio::select! {
                () = sleep(Duration::from_secs(60)) => "it ended",
                _ = &mut gone => { sleep(Duration::from_secs(1)).await; "the server confirmed the stop" }
            }
        });
        until_settled(task, owner).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_is_asked_to_stop_still_says_what_became_of_it() {
        let began = tokio::time::Instant::now();
        let read = async {
            let _unanswered = Unanswered::begin();
            // What the same read does next is stopped as soon as it begins.
            [statement().await, statement().await]
        };
        let answers = stoppable(sleep(Duration::from_secs(5)), read).await;
        assert_eq!((answers, began.elapsed().as_secs()), (Some(["the server confirmed the stop"; 2]), 7));
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_stops_a_read_that_ends_by_itself_or_whose_caller_can_not_ask() {
        assert_eq!(stoppable(sleep(Duration::from_secs(61)), statement()).await, Some("it ended"));
        assert_eq!(statement().await, "it ended");
        let unasked = tokio::time::timeout(Duration::from_secs(600), stop_asked()).await;
        assert!(unasked.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_read_that_its_server_has_to_answer_for_is_waited_for() {
        let began = tokio::time::Instant::now();
        let before = async {
            sleep(Duration::from_secs(600)).await;
            Unanswered::begin()
        };
        assert!(stoppable(sleep(Duration::from_secs(1)), before).await.is_none());
        assert_eq!(began.elapsed().as_secs(), 1);
        let after = async {
            let unanswered = Unanswered::begin();
            sleep(Duration::from_secs(5)).await;
            drop(unanswered);
            sleep(Duration::from_secs(600)).await;
        };
        assert!(stoppable(async {}, after).await.is_none());
        assert_eq!(began.elapsed().as_secs(), 6);
    }
}
