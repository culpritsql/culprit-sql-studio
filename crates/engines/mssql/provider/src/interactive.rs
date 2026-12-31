//! A statement a person started keeps its session until SQL Server answers it, or confirms that it stopped.
use crate::{
    conn::{MsClient, Pool},
    failure::{Answer, Failure},
    stop,
};
use culprit_model::{
    Result,
    i18n::LanguageContext,
    statement_end::{LeftBehind, PersonsStatement},
};
use culprit_protocol::{CollectionStop, SourceShutdown, confirm_shutdown};
use culprit_read::{Connecting, Ended, ReadWork, until_ended};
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

/// Connect and run `work` within `limit`, in a task that owns the session. Dropping the caller stops the statement on
/// the server. Nobody waits for the proof then, so this provider stays closed, unless no statement had been sent yet.
/// A caller who asks for a stop waits for the proof. `left`: what a stopped statement leaves. SQL Server confirms that nothing
/// runs any more, but not whether the statement was done before.
pub(crate) async fn until_settled<T: Send + 'static>(
    pool: &Arc<Pool>,
    limit: Duration,
    left: LeftBehind,
    work: impl for<'a> FnOnce(&'a mut MsClient, &'a Progress) -> BoxFuture<'a, Answer<T>> + Send + 'static,
) -> Result<T> {
    if let Some(observer) = &pool.observation {
        observer.untracked_enrichment();
    }
    let connecting = pool.connecting();
    let caller = pool.start_connecting(&connecting)?;
    let worker = pool.start_work()?;
    let (owner, cancelled) = oneshot::channel();
    let language = LanguageContext::current();
    // The pool holds the SSH route, which has to outlive the caller until the server has answered.
    let pool = pool.clone();
    let task = tokio::spawn(async move {
        let (result, shutdown) =
            language.run_async(settle(pool, connecting, &worker, (limit, left), work, cancelled)).await;
        worker.complete(shutdown);
        (result, shutdown)
    });
    let (result, shutdown) =
        culprit_read::until_settled(task, owner).await.map_err(|_| CollectionStop::CancellationUnconfirmed.error())?;
    caller.complete(shutdown);
    result
}

async fn settle<T: Send>(
    pool: Arc<Pool>,
    connecting: Connecting,
    worker: &ReadWork,
    (limit, left): (Duration, LeftBehind),
    work: impl for<'a> FnOnce(&'a mut MsClient, &'a Progress) -> BoxFuture<'a, Answer<T>> + Send,
    mut cancelled: oneshot::Receiver<()>,
) -> (Result<T>, SourceShutdown) {
    let started = Instant::now();
    let connected = tokio::select! {
        biased;
        _ = &mut cancelled => Err(CollectionStop::Cancelled),
        connected = tokio::time::timeout(limit, pool.connect_for_person(worker, &connecting)) =>
            connected.map_err(|_| CollectionStop::TimedOut),
    };
    let connected = match connected {
        Ok(connected) => connected,
        Err(stop) => Err(pool.give_up(&connecting, stop).await),
    };
    let mut client = match connected {
        Ok(client) => client,
        // Settings of a session that were left without an answer have already closed the pool.
        Err(error) => return (Err(error), pool.source_shutdown()),
    };
    let progress = Progress::default();
    let limit = limit.saturating_sub(started.elapsed());
    let sent = PersonsStatement::sent_now(limit);
    let stopping = || {
        progress.stopping.store(true, Ordering::Relaxed);
        progress.rows.load(Ordering::Relaxed)
    };
    let request = async { work(&mut client, &progress).await };
    let result = match until_ended(request, limit, &mut cancelled, stopping).await {
        // A statement that finishes while it is stopped keeps its result: it may have committed a change.
        Ended::Itself(answer) | Ended::Stopped(_, Some(answer @ Ok(_))) => answer,
        Ended::Unsent(reason) => return (Err(reason.error()), SourceShutdown::Quiescent),
        Ended::Stopped(reason, _) => Err(Failure::Unsettled(sent.ended(reason.error(), false, left))),
    };
    // Without a complete answer, only the acknowledgement proves that nothing runs. It comes after every row
    // SQL Server had already sent, which can be several megabytes.
    let shutdown = match &result {
        Err(Failure::Unsettled(_)) if !stop::confirmed(&mut client).await => SourceShutdown::Unconfirmed,
        _ => SourceShutdown::Quiescent,
    };
    (confirm_shutdown(shutdown, result.map_err(Failure::into_error)), shutdown)
}
