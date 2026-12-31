//! One cancellation boundary for interactive provider futures. Dropping the operation drops the driver/session;
//! providers that launch native work keep an OperationGuard in their caller and pass its handle to that work.

use culprit_model::{
    error::Result,
    error_detail::CollectionStop,
    limits::{QUERY_TIMEOUT, SETTLEMENT_ALLOWANCE},
};
use culprit_read::Unanswered;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

const BLOCKING_WORKERS_PER_WORKSPACE: usize = 2;

/// Bounds disk and CPU work for one workspace. All handles cloned from it share the same queue.
#[derive(Clone)]
pub struct BlockingPool {
    permits: Arc<Semaphore>,
}

impl Default for BlockingPool {
    fn default() -> Self {
        Self { permits: Arc::new(Semaphore::new(BLOCKING_WORKERS_PER_WORKSPACE)) }
    }
}

impl BlockingPool {
    /// A queued request can be cancelled. A worker that already started owns its permit until it returns.
    pub fn run<T, W>(&self, work: W) -> impl Future<Output = Result<T>> + Send + use<T, W>
    where
        T: Send + 'static,
        W: FnOnce() -> Result<T> + Send + 'static,
    {
        run_blocking(Arc::clone(&self.permits), work)
    }
}

async fn run_blocking<T: Send + 'static>(
    permits: Arc<Semaphore>,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let request = crate::RequestOperation::current();
    if let Some(request) = &request {
        request.require_worker();
    }
    let guard = culprit_model::limits::OperationGuard::new(QUERY_TIMEOUT)?;
    let handle = guard.handle();
    let permit = tokio::time::timeout(handle.remaining(), permits.acquire_owned())
        .await
        .map_err(|_| {
            culprit_model::error::Error::new(
                culprit_model::error::ErrorCode::Timeout,
                culprit_model::t!("engine.operation.busy"),
            )
        })?
        .map_err(|_| culprit_model::error::Error::internal(culprit_model::t!("engine.operation.unavailable")))?;
    let language = culprit_model::i18n::LanguageContext::current();
    tokio::task::spawn_blocking(move || {
        language.run(move || {
            let _permit = permit;
            handle.check()?;
            // The first worker that actually starts releases staged fields to this request’s audit. Later workers share that receipt.
            match request {
                Some(request) => request.in_worker(work),
                None => work(),
            }
        })
    })
    .await
    .map_err(|_| culprit_model::error::Error::internal(culprit_model::t!("engine.operation.stopped")))?
}

// Each of the next four takes a whole read. If it stayed in their futures, every function that waits for one of them would
// carry copies of all its state on the stack. So the read moves to the heap when they are called, not when they run.

/// A statement of a person, whose provider stops it at `limit`. The provider is dropped only when its proof of that is
/// overdue. Then nobody knows whether the statement still runs, and that is what the person has to read.
pub(crate) fn statement<T>(
    limit: Duration,
    future: impl Future<Output = Result<T>>,
) -> impl Future<Output = Result<T>> {
    let unproven = CollectionStop::CancellationUnconfirmed;
    or_without_answer(ended_by(limit + SETTLEMENT_ALLOWANCE, unproven, future), unproven)
}

pub(crate) fn within<T>(timeout: Duration, future: impl Future<Output = Result<T>>) -> impl Future<Output = Result<T>> {
    while_wanted(ended_by(timeout, CollectionStop::TimedOut, future))
}

/// A caller who asks for a stop gets the provider's own answer, for as long as a server may take to confirm it.
pub(crate) fn while_wanted<T>(future: impl Future<Output = Result<T>>) -> impl Future<Output = Result<T>> {
    or_without_answer(future, CollectionStop::Cancelled)
}

fn ended_by<T>(
    timeout: Duration,
    otherwise: CollectionStop,
    future: impl Future<Output = Result<T>>,
) -> impl Future<Output = Result<T>> {
    let future = Box::pin(future);
    async move { tokio::time::timeout(timeout, future).await.map_err(|_| otherwise.error())? }
}

fn or_without_answer<T>(
    future: impl Future<Output = Result<T>>,
    otherwise: CollectionStop,
) -> impl Future<Output = Result<T>> {
    let future = Box::pin(future);
    async move {
        let unanswered = Unanswered::begin();
        let without_answer = async {
            unanswered.stop_asked().await;
            tokio::time::sleep(SETTLEMENT_ALLOWANCE).await;
        };
        tokio::select! {
            biased;
            result = future => result,
            () = without_answer => Err(otherwise.error()),
        }
    }
}

/// Work of an admitted read before anything is sent to its database. Whoever asks for a stop doesn't wait for it.
pub(crate) fn unless_stopped<T>(work: impl Future<Output = Result<T>>) -> impl Future<Output = Result<T>> {
    let work = Box::pin(work);
    async move {
        let unanswered = Unanswered::begin();
        tokio::select! {
            biased;
            result = work => result,
            () = unanswered.stop_asked() => Err(CollectionStop::Cancelled.error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::error::Result;

    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn deadline_drops_the_provider_future_and_preserves_provider_errors() {
        let dropped = Arc::new(AtomicBool::new(false));
        let owned = Dropped(dropped.clone());
        let error = within(Duration::from_millis(10), async move {
            let _owned = owned;
            std::future::pending::<Result<()>>().await
        })
        .await
        .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::Timeout);
        assert!(dropped.load(Ordering::Acquire));
        let error =
            statement(QUERY_TIMEOUT, async { Err::<(), _>(culprit_model::error::Error::invalid("bad statement")) })
                .await
                .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    }

    #[test]
    fn a_large_read_leaves_the_stack_of_its_caller_free() {
        const MOST: usize = 1024;
        let read = || async {
            let state = [0_u8; 64 * 1024];
            tokio::task::yield_now().await;
            Ok(state.len())
        };
        assert!(size_of_val(&read()) > 64 * 1024, "the read of this test isn't large");
        for (name, bytes) in [
            ("statement", size_of_val(&statement(QUERY_TIMEOUT, read()))),
            ("within", size_of_val(&within(QUERY_TIMEOUT, read()))),
            ("while_wanted", size_of_val(&while_wanted(read()))),
            ("unless_stopped", size_of_val(&unless_stopped(read()))),
        ] {
            assert!(bytes <= MOST, "{name} holds {bytes} bytes of its read; the read belongs on the heap");
        }
    }

    /// How a read ends that nobody wants any more, right from its beginning.
    async fn unwanted(work: impl Future<Output = Result<()>>) -> CollectionStop {
        CollectionStop::from_error(&culprit_read::stoppable(async {}, work).await.unwrap().unwrap_err())
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_that_hears_of_a_stop_gives_its_own_answer_and_any_other_is_dropped() {
        let hears = within(QUERY_TIMEOUT, async {
            Unanswered::begin().stop_asked().await;
            Err(CollectionStop::CancellationUnconfirmed.error())
        });
        assert_eq!(unwanted(hears).await, CollectionStop::CancellationUnconfirmed);

        let dropped = Arc::new(AtomicBool::new(false));
        let owned = Dropped(dropped.clone());
        let began = tokio::time::Instant::now();
        let deaf = within(QUERY_TIMEOUT, async move {
            let _owned = owned;
            std::future::pending().await
        });
        assert_eq!(unwanted(deaf).await, CollectionStop::Cancelled);
        assert_eq!(began.elapsed(), SETTLEMENT_ALLOWANCE);
        assert!(dropped.load(Ordering::Acquire));

        // Nobody can say whether a statement of a person has ended then.
        let deaf = || statement(QUERY_TIMEOUT, std::future::pending());
        assert_eq!(unwanted(deaf()).await, CollectionStop::CancellationUnconfirmed);
        let late: Result<()> = deaf().await;
        assert_eq!(CollectionStop::from_error(&late.unwrap_err()), CollectionStop::CancellationUnconfirmed);

        let began = tokio::time::Instant::now();
        assert_eq!(unwanted(unless_stopped(std::future::pending())).await, CollectionStop::Cancelled);
        assert_eq!(began.elapsed(), Duration::ZERO, "nothing was sent, so nobody waits");
    }

    #[tokio::test]
    async fn caller_cancellation_drops_the_driver_instead_of_detaching_it() {
        let dropped = Arc::new(AtomicBool::new(false));
        let owned = Dropped(dropped.clone());
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(statement(QUERY_TIMEOUT, async move {
            let _owned = owned;
            let _ = started.send(());
            std::future::pending::<Result<()>>().await
        }));
        ready.await.unwrap();
        task.abort();
        let _ = task.await;
        assert!(dropped.load(Ordering::Acquire));
    }

    #[tokio::test(start_paused = true)]
    async fn validation_and_execution_share_one_deadline() {
        let error = within(Duration::from_millis(20), async {
            tokio::time::sleep(Duration::from_millis(12)).await;
            tokio::time::sleep(Duration::from_millis(12)).await;
            Ok::<_, culprit_model::error::Error>(())
        })
        .await
        .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::Timeout);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocking_work_leaves_the_async_executor_responsive() {
        let pool = BlockingPool::default();
        let (release, waiting) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(pool.run(move || {
            let _ = started.send(());
            waiting
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| culprit_model::error::Error::internal("worker release timed out"))?;
            Ok(7)
        }));
        ready.await.unwrap();
        let responsive = !task.is_finished();
        release.send(()).unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 7);
        assert!(responsive);
    }

    #[tokio::test]
    async fn running_work_keeps_its_slot_after_caller_cancellation() {
        let pool = BlockingPool::default();
        let (release, waiting) = std::sync::mpsc::channel::<()>();
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(pool.run(move || {
            started.send(()).unwrap();
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(())
        }));
        ready.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(pool.permits.available_permits(), BLOCKING_WORKERS_PER_WORKSPACE - 1);
        release.send(()).unwrap();
        let _all = tokio::time::timeout(
            Duration::from_secs(2),
            pool.permits.acquire_many(BLOCKING_WORKERS_PER_WORKSPACE as u32),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    async fn busy_workspaces_do_not_delay_each_other() {
        let home = tempfile::tempdir().unwrap();
        let first =
            crate::Workspace::open_in(home.path().join("first"), Arc::new(culprit_portable_roster::builtin_roster()));
        let second =
            crate::Workspace::open_in(home.path().join("second"), Arc::new(culprit_portable_roster::builtin_roster()));
        let held = first.blocking().permits.acquire_many(BLOCKING_WORKERS_PER_WORKSPACE as u32).await.unwrap();
        let first_reports = first.reports();
        let second_reports = second.reports();
        let waiting = first_reports.background(|_| Ok(11));
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            result = &mut waiting => panic!("a saturated workspace started another read: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(2), second_reports.background(|_| Ok(7))) => {
                assert_eq!(result.unwrap().unwrap(), 7);
            }
        }
        drop(held);
        assert_eq!(waiting.await.unwrap(), 11);
    }

    #[tokio::test]
    async fn cancelled_queued_work_never_starts() {
        let pool = BlockingPool::default();
        let held = pool.permits.acquire_many(BLOCKING_WORKERS_PER_WORKSPACE as u32).await.unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(pool.run(move || {
            let _ = started.send(());
            Ok(())
        }));
        tokio::task::yield_now().await;
        task.abort();
        let _ = task.await;
        drop(held);
        assert!(tokio::time::timeout(Duration::from_secs(2), ready).await.unwrap().is_err());
    }
}
