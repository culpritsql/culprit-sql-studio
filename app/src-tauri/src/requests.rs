//! Ordered request ownership per window. Search retires by drop; archive work and reads of a database cooperatively settle
//! their admitted owner.
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::error_detail::CollectionStop;
use culprit_model::limits::{OperationGuard, OperationHandle};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

struct Request {
    id: String,
    canceled: Arc<Notify>,
    started: bool,
}

#[derive(Default)]
pub(crate) struct WindowRequests {
    active: Mutex<HashMap<String, Request>>,
    gate: Option<Arc<Semaphore>>,
}

fn canceled() -> Error {
    Error::new(ErrorCode::QueryFailed, culprit_model::t!("desktop.requests.canceled"))
}

impl WindowRequests {
    /// Serialize preview work while allowing a replacement to wait for the canceled future to release its permit.
    pub(crate) fn serialized() -> Self {
        Self { gate: Some(Arc::new(Semaphore::new(1))), ..Self::default() }
    }

    /// Registration precedes the async invocation, so a late old invocation cannot replace a newer request.
    pub(crate) fn begin(&self, window: &str, id: String) -> Result<()> {
        if id.is_empty() || id.len() > 128 {
            return Err(Error::invalid(culprit_model::t!("desktop.requests.invalid_id")));
        }
        let request = Request { id, canceled: Arc::new(Notify::new()), started: false };
        if let Some(previous) = self.active.lock().unwrap_or_else(|e| e.into_inner()).insert(window.into(), request) {
            previous.canceled.notify_one();
        }
        Ok(())
    }

    pub(crate) fn cancel(&self, window: &str, id: &str) {
        let mut requests = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if requests.get(window).is_some_and(|request| request.id == id)
            && let Some(request) = requests.remove(window)
        {
            request.canceled.notify_one();
        }
    }

    pub(crate) fn close(&self, window: &str) {
        if let Some(request) = self.active.lock().unwrap_or_else(|e| e.into_inner()).remove(window) {
            request.canceled.notify_one();
        }
    }

    fn owner<'a>(&'a self, window: &'a str, id: &str) -> Result<Owner<'a>> {
        let signal = {
            let mut requests = self.active.lock().unwrap_or_else(|e| e.into_inner());
            let request =
                requests.get_mut(window).filter(|request| request.id == id && !request.started).ok_or_else(canceled)?;
            request.started = true;
            request.canceled.clone()
        };
        Ok(Owner { requests: self, window, signal })
    }
    async fn slot(&self) -> Result<Option<OwnedSemaphorePermit>> {
        match &self.gate {
            Some(gate) => gate.clone().acquire_owned().await.map(Some).map_err(|_| canceled()),
            None => Ok(None),
        }
    }
    pub(crate) async fn run<T>(&self, window: &str, id: &str, work: impl Future<Output = Result<T>>) -> Result<T> {
        let owner = self.owner(window, id)?;
        let signal = owner.signal.clone();
        let work = async {
            let _permit = self.slot().await?;
            work.await
        };
        tokio::select! {
            biased;
            _ = signal.notified() => Err(canceled()),
            result = work => owner.publish(result, None),
        }
    }
    /// A read of a database. Dropping it would leave a connection that nobody can say anything about, so its server is asked
    /// to stop instead, and its answer decides whether the connection is free again.
    pub(crate) async fn run_read<T>(&self, window: &str, id: &str, read: impl Future<Output = Result<T>>) -> Result<T> {
        let stop = CancellationToken::new();
        let settled = |permit| async {
            let _permit = permit;
            culprit_workspace::stoppable(stop.cancelled(), read).await.unwrap_or_else(|| Err(canceled()))
        };
        self.run_settled(window, id, &stop, settled).await
    }
    /// Warehouse analysis cooperatively settles admitted work. The callback can transfer the SAME owned slot
    /// to its CPU worker, so dropping this caller cannot release it while that worker is still active.
    pub(crate) async fn run_settled<T, F, Reading>(
        &self,
        window: &str,
        id: &str,
        cancellation: &CancellationToken,
        work: F,
    ) -> Result<T>
    where
        F: FnOnce(Option<OwnedSemaphorePermit>) -> Reading,
        Reading: Future<Output = Result<T>>,
    {
        let owner = self.owner(window, id)?;
        let signal = owner.signal.clone();
        let permit = tokio::select! {
            biased;
            _ = signal.notified() => { cancellation.cancel(); return Err(canceled()); }
            _ = cancellation.cancelled() => return Err(canceled()),
            permit = self.slot() => permit?,
        };
        let work = async {
            if cancellation.is_cancelled() {
                return Err(canceled());
            }
            work(permit).await
        };
        tokio::pin!(work);
        tokio::select! {
            biased;
            _ = signal.notified() => {
                cancellation.cancel();
                let _ = work.await;
                Err(canceled())
            }
            result = &mut work => owner.publish(result, Some(cancellation)),
        }
    }
}

/// Move the window's slot into the actual reader. BlockingPool carries the request language to its worker.
pub(crate) async fn settle_import<T: Send + 'static>(
    blocking: &culprit_workspace::BlockingPool,
    permit: Option<OwnedSemaphorePermit>,
    cancellation: &CancellationToken,
    timeout: std::time::Duration,
    read: impl FnOnce(&OperationHandle) -> Result<T> + Send + 'static,
) -> Result<T> {
    if cancellation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    let guard = OperationGuard::new(timeout)?;
    let operation = guard.handle();
    let work = blocking.run(move || {
        let _permit = permit;
        operation.check()?;
        let value = read(&operation)?;
        operation.check()?;
        Ok(value)
    });
    tokio::pin!(work);
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => {
            drop(guard);
            let _ = work.await;
            Err(CollectionStop::Cancelled.error())
        },
        result = &mut work => result,
    }
}

struct Owner<'a> {
    requests: &'a WindowRequests,
    window: &'a str,
    signal: Arc<Notify>,
}

impl Owner<'_> {
    /// A callback may replace its owner in the same poll in which it finishes.
    fn publish<T>(&self, result: Result<T>, cancellation: Option<&CancellationToken>) -> Result<T> {
        if self.is_current() && !cancellation.is_some_and(CancellationToken::is_cancelled) {
            return result;
        }
        if let Some(token) = cancellation {
            token.cancel();
        }
        Err(canceled())
    }

    fn is_current(&self) -> bool {
        self.requests
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(self.window)
            .is_some_and(|request| Arc::ptr_eq(&request.canceled, &self.signal))
    }
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        let mut requests = self.requests.active.lock().unwrap_or_else(|e| e.into_inner());
        if requests.get(self.window).is_some_and(|request| Arc::ptr_eq(&request.canceled, &self.signal)) {
            requests.remove(self.window);
        }
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::error::{Error, Result};

    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::sync::{Semaphore, oneshot};

    #[tokio::test]
    async fn import_worker_inherits_language_and_respects_cancellation_before_admission() {
        let blocking = culprit_workspace::BlockingPool::default();
        let cancellation = CancellationToken::new();
        let timeout = Duration::from_secs(2);
        let language = culprit_model::i18n::scope_async(
            "fr",
            settle_import(&blocking, None, &cancellation, timeout, |_| {
                Ok(culprit_model::i18n::current().code.to_owned())
            }),
        )
        .await
        .unwrap();
        assert_eq!(language, "fr");
        cancellation.cancel();
        let error =
            settle_import::<()>(&blocking, None, &cancellation, timeout, |_| panic!("canceled before admission"))
                .await
                .unwrap_err();
        assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
    }

    #[tokio::test]
    async fn a_search_replaced_in_its_final_poll_cannot_publish_success_or_failure() {
        let requests = WindowRequests::serialized();
        for result in [Ok("obsolete"), Err(Error::internal("old error"))] {
            requests.begin("main", "old".into()).unwrap();
            let old = requests
                .run("main", "old", async {
                    requests.begin("main", "new".into()).unwrap();
                    result
                })
                .await
                .unwrap_err();
            assert_eq!(old.message, canceled().message);
            assert_eq!(requests.run("main", "new", async { Ok("active") }).await.unwrap(), "active");
            assert!(requests.active.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn replacement_drops_slow_work_and_releases_its_search_slot() {
        let requests = Arc::new(WindowRequests::serialized());
        let gate = Arc::new(Semaphore::new(1));
        requests.begin("main", "old".into()).unwrap();
        let (started, ready) = oneshot::channel();
        let previous = requests.clone();
        let slot = gate.clone();
        let old = tokio::spawn(async move {
            previous
                .run("main", "old", async {
                    let _permit = slot.acquire().await.unwrap();
                    started.send(()).unwrap();
                    std::future::pending::<Result<()>>().await
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), ready).await.unwrap().unwrap();
        requests.begin("main", "new".into()).unwrap();
        let next = requests.run("main", "new", async {
            let _permit = gate.acquire().await.unwrap();
            Ok("new result")
        });
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), next).await.unwrap().unwrap(), "new result");
        assert!(old.await.unwrap().is_err());
        assert!(requests.active.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_replaced_read_ends_on_its_server_before_the_next_one_starts() {
        let requests = Arc::new(WindowRequests::serialized());
        requests.begin("main", "old".into()).unwrap();
        let (started, ready) = oneshot::channel();
        let confirmed = Arc::new(AtomicBool::new(false));
        let (previous, server) = (requests.clone(), confirmed.clone());
        let old = tokio::spawn(async move {
            previous
                .run_read("main", "old", async {
                    let _unanswered = culprit_workspace::Unanswered::begin();
                    started.send(()).unwrap();
                    culprit_workspace::stop_asked().await;
                    tokio::task::yield_now().await;
                    server.store(true, Ordering::SeqCst);
                    Err::<(), _>(CollectionStop::Cancelled.error())
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), ready).await.unwrap().unwrap();
        requests.begin("main", "new".into()).unwrap();
        let next = requests.run_read("main", "new", async { Ok(confirmed.load(Ordering::SeqCst)) });
        assert!(tokio::time::timeout(Duration::from_secs(2), next).await.unwrap().unwrap());
        assert_eq!(old.await.unwrap().unwrap_err().message, canceled().message);
        assert!(requests.active.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn serialized_windows_do_not_start_work_until_the_previous_owner_retires() {
        let requests = Arc::new(WindowRequests::serialized());
        requests.begin("first", "a".into()).unwrap();
        let (started, ready) = oneshot::channel();
        let active = requests.clone();
        let old = tokio::spawn(async move {
            active
                .run("first", "a", async {
                    started.send(()).unwrap();
                    std::future::pending::<Result<()>>().await
                })
                .await
        });
        ready.await.unwrap();
        requests.begin("second", "b".into()).unwrap();
        let polled = Arc::new(AtomicBool::new(false));
        let next_requests = requests.clone();
        let observed = polled.clone();
        let next = tokio::spawn(async move {
            next_requests
                .run("second", "b", async {
                    observed.store(true, Ordering::SeqCst);
                    Ok(42)
                })
                .await
        });
        tokio::task::yield_now().await;
        assert!(!polled.load(Ordering::SeqCst));
        requests.close("first");
        assert!(old.await.unwrap().is_err());
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), next).await.unwrap().unwrap().unwrap(), 42);
        assert!(polled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn late_invocations_and_cancellations_cannot_retire_a_newer_search() {
        let requests = WindowRequests::default();
        requests.begin("main", "old".into()).unwrap();
        requests.begin("main", "new".into()).unwrap();
        let polled = AtomicBool::new(false);
        assert!(
            requests
                .run("main", "old", async {
                    polled.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .is_err()
        );
        assert!(!polled.load(Ordering::SeqCst));
        requests.cancel("main", "old");
        assert_eq!(requests.run("main", "new", async { Ok(42) }).await.unwrap(), 42);
    }

    #[tokio::test]
    async fn cancellation_before_dispatch_and_window_close_start_no_work() {
        let requests = WindowRequests::default();
        for close in [false, true] {
            requests.begin("main", "pending".into()).unwrap();
            if close {
                requests.close("main");
            } else {
                requests.cancel("main", "pending");
            }
            let polled = AtomicBool::new(false);
            assert!(
                requests
                    .run("main", "pending", async {
                        polled.store(true, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
                    .is_err()
            );
            assert!(!polled.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn windows_have_independent_searches_and_errors_are_retryable() {
        let requests = WindowRequests::default();
        requests.begin("first", "a".into()).unwrap();
        requests.begin("second", "b".into()).unwrap();
        requests.close("first");
        assert!(requests.run::<()>("second", "b", async { Err(Error::internal("test failure")) }).await.is_err());
        assert!(requests.active.lock().unwrap().is_empty());
        requests.begin("second", "retry".into()).unwrap();
        assert!(requests.run("second", "retry", async { Ok(()) }).await.is_ok());
    }

    #[tokio::test]
    async fn duplicate_dispatch_starts_no_work_and_dropped_callers_release_their_owner() {
        let requests = Arc::new(WindowRequests::default());
        requests.begin("main", "id".into()).unwrap();
        let (started, ready) = oneshot::channel();
        let active = requests.clone();
        let task = tokio::spawn(async move {
            active
                .run("main", "id", async {
                    started.send(()).unwrap();
                    std::future::pending::<Result<()>>().await
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), ready).await.unwrap().unwrap();
        let polled = AtomicBool::new(false);
        assert!(
            requests
                .run("main", "id", async {
                    polled.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .is_err()
        );
        assert!(!polled.load(Ordering::SeqCst));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(requests.active.lock().unwrap().is_empty());
    }

    mod settlement;
}
