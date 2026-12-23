//! A statement a person started keeps its session until SQL Server answers it, or confirms that it stopped.
use crate::{
    conn::{MsClient, Pool},
    failure::{Answer, Failure},
    read::{CANCELLATION_DRAIN_GRACE, STREAMING_DRAIN_GRACE, stop_confirmed},
};
use culprit_model::{Result, i18n::LanguageContext, limits::STOP_CONFIRMATION_TIMEOUT};
use culprit_protocol::{CollectionStop, SourceShutdown};
use culprit_read::ReadWork;
use futures_util::future::BoxFuture;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

/// How far a statement has come, and whether to go on with it.
#[derive(Default)]
pub(crate) struct Progress {
    sent: AtomicBool,
    rows: AtomicBool,
    stopping: AtomicBool,
}
impl Progress {
    /// Call it at every complete row. A reply left anywhere else can hide SQL Server's confirmation from the driver.
    pub(crate) fn row(&self) -> Result<()> {
        self.rows.store(true, Ordering::Relaxed);
        self.go_on()
    }
    /// Call it before sending another request. A statement that is being stopped sends nothing more.
    pub(crate) fn go_on(&self) -> Result<()> {
        if self.stopping.load(Ordering::Relaxed) { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
    }
}

/// Connect and run `work` within `limit`, in a task that owns the session. Dropping the caller stops the statement on the server. Nobody waits for
/// the proof then, so this provider stays closed.
pub(crate) async fn until_settled<T: Send + 'static>(
    pool: &Arc<Pool>,
    limit: Duration,
    work: impl for<'a> FnOnce(&'a mut MsClient, &'a Progress) -> BoxFuture<'a, Answer<T>> + Send + 'static,
) -> Result<T> {
    if let Some(observer) = &pool.observation {
        observer.untracked_enrichment();
    }
    let caller = pool.start_work()?;
    let worker = pool.start_work()?;
    let (owner, cancelled) = oneshot::channel();
    let language = LanguageContext::current();
    // The pool holds the SSH route, which has to outlive the caller until the server has answered.
    let pool = pool.clone();
    let task = tokio::spawn(async move {
        let (result, shutdown) = language.run_async(settle(pool, &worker, limit, work, cancelled)).await;
        worker.complete(shutdown);
        (result, shutdown)
    });
    let (result, shutdown) = task.await.map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
    drop(owner);
    caller.complete(shutdown);
    result
}

async fn settle<T: Send>(
    pool: Arc<Pool>,
    worker: &ReadWork,
    limit: Duration,
    work: impl for<'a> FnOnce(&'a mut MsClient, &'a Progress) -> BoxFuture<'a, Answer<T>> + Send,
    mut cancelled: oneshot::Receiver<()>,
) -> (Result<T>, SourceShutdown) {
    let started = Instant::now();
    let connected = tokio::select! {
        biased;
        _ = &mut cancelled => Err(CollectionStop::Cancelled.error()),
        connected = tokio::time::timeout(limit, pool.connect_for_person(worker)) =>
            connected.unwrap_or_else(|_| Err(CollectionStop::TimedOut.error())),
    };
    let mut client = match connected {
        Ok(client) => client,
        // A login left without an answer has already closed the pool.
        Err(error) => return (Err(error), pool.source_shutdown()),
    };
    let progress = Progress::default();
    let limit = limit.saturating_sub(started.elapsed());
    let result = {
        let reply = async {
            progress.sent.store(true, Ordering::Relaxed);
            work(&mut client, &progress).await
        };
        tokio::pin!(reply);
        let reason = tokio::select! {
            biased;
            _ = &mut cancelled => Err(CollectionStop::Cancelled),
            _ = tokio::time::sleep(limit) => Err(CollectionStop::TimedOut),
            answer = &mut reply => Ok(answer),
        };
        match reason {
            Ok(answer) => answer,
            Err(reason) if !progress.sent.load(Ordering::Relaxed) => {
                return (Err(reason.error()), SourceShutdown::Quiescent);
            }
            Err(reason) => {
                progress.stopping.store(true, Ordering::Relaxed);
                let grace = if progress.rows.load(Ordering::Relaxed) {
                    STREAMING_DRAIN_GRACE
                } else {
                    CANCELLATION_DRAIN_GRACE
                };
                // A statement that finishes now keeps its result: it may have committed a change.
                match tokio::time::timeout(grace, &mut reply).await {
                    Ok(Ok(result)) => Ok(result),
                    _ => Err(Failure::Unsettled(reason.error())),
                }
            }
        }
    };
    // Without a complete answer, only the acknowledgement proves that nothing runs. It comes after every row
    // SQL Server had already sent, which can be several megabytes.
    let settled = match &result {
        Ok(_) | Err(Failure::Refused(_)) => true,
        Err(Failure::Unsettled(_)) => stop_confirmed(&mut client, STOP_CONFIRMATION_TIMEOUT).await,
    };
    if settled {
        (result.map_err(Failure::into_error), SourceShutdown::Quiescent)
    } else {
        (Err(CollectionStop::CancellationUnconfirmed.error()), SourceShutdown::Unconfirmed)
    }
}
