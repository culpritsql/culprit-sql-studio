//! One owner retains each blocking SQLite call through statement finalization and connection close.
mod accounting;
use crate::{lost_read, map_error, task_stopped};
pub(crate) use accounting::FileAccounting;
use culprit_model::GrammarProfile;
use culprit_model::statement_end::{LeftBehind, PersonsStatement};
use culprit_model::{Result, limits};
use culprit_protocol::lost_read::SessionJournal;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionStop, ReadConnectionOutcome, ReadConnectionStage, SourceShutdown};
use culprit_read::{ReadFence, ReadWork, SessionRecord, StatementSettlement};

use rusqlite::{Connection, OpenFlags};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

/// An absolute checkpoint for the same file reader from setup through connection close.
pub type FileReadCheckpoint = Arc<dyn Fn(u32, Option<ClientReadMetrics>) + Send + Sync>;

pub struct FileReadObservation {
    pub checkpoint: FileReadCheckpoint,
    pub settle: StatementSettlement,
}

pub trait FileReadObserver: Send + Sync {
    fn partial_coverage(&self);
    fn reader_started(&self) -> FileReadObservation;
}

const BUSY_WAIT: Duration = Duration::from_millis(20);
static STATEMENTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
const CLOSE_GRACE: Duration = Duration::from_millis(500);
pub(crate) const STATEMENT_PREFIX: &str = "/* culprit */ ";
/// Every file session refuses writes before it reads.
pub(crate) const SESSION_SETUP: [&str; 2] =
    ["/* culprit */ PRAGMA query_only=1", "/* culprit */ PRAGMA trusted_schema=OFF"];

#[derive(Clone, Default)]
struct Interruption(Arc<Mutex<Option<rusqlite::InterruptHandle>>>);
impl Interruption {
    fn interrupt(&self) {
        if let Some(handle) = self.0.lock().expect("SQLite interruption owner").as_ref() {
            handle.interrupt();
        }
    }
}
struct CancelOnDrop(Interruption);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.interrupt();
    }
}
#[derive(Clone)]
pub(crate) struct FileReader {
    path: PathBuf,
    fence: ReadFence,
    worker: Arc<tokio::sync::Semaphore>,
    grammar: &'static GrammarProfile,
    observer: Option<Arc<dyn FileReadObserver>>,
    sessions: SessionRecord,
}
impl FileReader {
    #[cfg(test)]
    pub(crate) fn new(path: PathBuf) -> Self {
        Self::with_observer(path, crate::DRIVER.owner().grammar(), None)
    }

    pub(crate) fn with_observer(
        path: PathBuf,
        grammar: &'static GrammarProfile,
        observer: Option<Arc<dyn FileReadObserver>>,
    ) -> Self {
        let worker = Arc::new(tokio::sync::Semaphore::new(1));
        let (fence, sessions) = (ReadFence::default(), SessionRecord::default());
        Self { path, fence, worker, grammar, observer, sessions }
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// From here on, no read starts that this journal doesn't know about.
    pub(crate) fn journal_reads(&self, journal: Arc<dyn SessionJournal>) {
        self.sessions.keep_in(journal);
    }

    fn partial_coverage(&self) {
        if let Some(observer) = &self.observer {
            observer.partial_coverage();
        }
    }

    pub(crate) fn shutdown(&self) -> SourceShutdown {
        self.fence.shutdown()
    }

    pub(crate) async fn execute<T: Send + 'static>(
        &self,
        budget: Duration,
        operation: impl FnOnce(&mut Connection, &std::path::Path) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.with_observed_session(budget, move |conn, path, _, _| operation(conn, path)).await
    }

    pub(crate) async fn with_observed_session<T: Send + 'static>(
        &self,
        budget: Duration,
        operation: impl FnOnce(&mut Connection, &std::path::Path, limits::OperationHandle, FileAccounting) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        let accounting = FileAccounting::with_grammar(u32::MAX, self.grammar);
        self.owned(budget, accounting, self.observer.as_deref(), || {}, operation).await
    }

    /// Through Culprit, a person only reads from a file.
    pub(crate) async fn for_a_person<T: Send + 'static>(
        &self,
        limit: Duration,
        operation: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let sent = OnceLock::new();
        let has_its_turn = || {
            let _ = sent.set(PersonsStatement::sent_now(limit));
        };
        let accounting = FileAccounting::with_grammar(u32::MAX, self.grammar);
        let observer = self.observer.as_deref();
        let read = self.owned(limit, accounting, observer, has_its_turn, move |conn, _, _, _| operation(conn));
        read.await.map_err(|error| match sent.get() {
            Some(sent) => sent.ended(error, false, LeftBehind::OnlyRead),
            None => error,
        })
    }

    pub(crate) async fn with_accounting<T: Send + 'static>(
        &self,
        budget: Duration,
        accounting: FileAccounting,
        operation: impl FnOnce(&mut Connection, &std::path::Path, FileAccounting) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // This caller-supplied recorder may outlive/reuse several file operations. Never register copies as
        // independent normal readers or pretend its earlier counts belong to this invocation.
        self.owned(budget, accounting, None, || {}, move |conn, path, _, accounting| operation(conn, path, accounting))
            .await
    }
    async fn owned<T: Send + 'static>(
        &self,
        budget: Duration,
        mut accounting: FileAccounting,
        observer: Option<&dyn FileReadObserver>,
        has_its_turn: impl FnOnce(),
        operation: impl FnOnce(&mut Connection, &std::path::Path, limits::OperationHandle, FileAccounting) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        let asked = tokio::time::Instant::now();
        let permit = tokio::time::timeout(budget, self.worker.clone().acquire_owned())
            .await
            .map_err(|_| CollectionStop::TimedOut.error())?
            .map_err(|_| crate::execution_unavailable())?;
        let capacity = tokio::time::timeout(budget.saturating_sub(asked.elapsed()), STATEMENTS.acquire())
            .await
            .map_err(|_| CollectionStop::TimedOut.error())?
            .map_err(|_| crate::execution_unavailable())?;
        let left = budget.saturating_sub(asked.elapsed());
        let recorded = match self.sessions.journal() {
            Some(journal) => Some(lost_read::record(&*journal).await?),
            None => None,
        };
        // The file has nothing to do with how long the record took, so the time that was left begins only now.
        // The caller guard fences immediately on abandonment; a later worker completion cannot erase that debt.
        let guard = limits::OperationGuard::new(left)?;
        let handle = guard.handle();
        let caller = self.fence.start_work()?;
        let worker = self.fence.start_work()?;
        let unanswered = culprit_read::Unanswered::begin();
        self.partial_coverage();
        has_its_turn();
        let observation = observer.map(|observer| accounting.observe(observer.reader_started()));
        let interruption = Interruption::default();
        let cancellation = CancelOnDrop(interruption.clone());
        let path = self.path.clone();
        let remaining = handle.remaining();
        let mut task = tokio::task::spawn_blocking(move || {
            // The file is closed when this thread has ended, so the record stays locked until then.
            let _recorded = recorded;
            let _permit = permit;
            let _capacity = capacity;
            let observed = accounting.clone();
            let (result, shutdown) = run(&path, &worker, handle, interruption, accounting, operation);
            if let Some(settle) = observation {
                observed.publish();
                settle(shutdown);
            }
            worker.complete(shutdown);
            result
        });
        let ended = tokio::select! {
            biased;
            result = &mut task => Ok(result),
            () = unanswered.stop_asked() => Err(CollectionStop::Cancelled),
            () = tokio::time::sleep(remaining) => Err(CollectionStop::TimedOut),
        };
        let result = match ended {
            Ok(result) => result.map_err(|_| task_stopped()),
            Err(stop) => {
                cancellation.0.interrupt();
                drop(guard);
                match tokio::time::timeout(CLOSE_GRACE, &mut task).await {
                    Ok(Ok(_)) if self.shutdown() == SourceShutdown::Quiescent => {
                        caller.complete(SourceShutdown::Quiescent);
                        return Err(stop.error());
                    }
                    _ => return Err(CollectionStop::CancellationUnconfirmed.error()),
                }
            }
        };
        if result.is_ok() {
            caller.complete(SourceShutdown::Quiescent);
        }
        result?
    }
}

/// A connection for work that `_work` has to settle.
pub(crate) fn open(path: &std::path::Path, _work: &ReadWork) -> Result<Connection> {
    match std::fs::metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::NotFound,
                culprit_model::t!("provider.sqlite.open.no_file", path = path.display().to_string()),
            )
            .with_hint(culprit_model::t!("provider.sqlite.open.no_file.hint")));
        }
        Err(error) => {
            return Err(culprit_model::Error::database(
                culprit_model::ErrorCode::ConnectionFailed,
                culprit_model::error::DatabaseFailure::Unavailable,
                None,
            )
            .attach_native_detail(error.to_string()));
        }
    }
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|error| map_error(&error))
}

fn run<T>(
    path: &std::path::Path,
    work: &ReadWork,
    handle: limits::OperationHandle,
    interruption: Interruption,
    accounting: FileAccounting,
    operation: impl FnOnce(&mut Connection, &std::path::Path, limits::OperationHandle, FileAccounting) -> Result<T>,
) -> (Result<T>, SourceShutdown) {
    if let Err(error) = handle.check() {
        return (Err(error), SourceShutdown::Quiescent);
    }
    let attempt = accounting.connection_work().map(|work| work.begin());
    let phase = attempt.as_ref().map(|attempt| attempt.phase(ReadConnectionStage::Acquire, None));
    accounting.publish();
    let opened = open(path, work);
    if let Some(phase) = phase {
        phase.finish(match &opened {
            Ok(_) => ReadConnectionOutcome::Completed,
            Err(error) => ReadConnectionOutcome::from_error(error),
        });
    }
    let mut conn = match opened {
        Ok(conn) => conn,
        Err(error) => return (Err(error), SourceShutdown::Quiescent),
    };
    *interruption.0.lock().expect("SQLite interruption owner") = Some(conn.get_interrupt_handle());
    let result = (|| {
        use limits::MAX_RESULT_BYTES;
        use rusqlite::limits::Limit::{SQLITE_LIMIT_LENGTH, SQLITE_LIMIT_SQL_LENGTH};
        for (limit, bytes) in [
            (SQLITE_LIMIT_LENGTH, MAX_RESULT_BYTES),
            // Preserve the caller's SQL budget when Culprit prefixes the statement.
            (SQLITE_LIMIT_SQL_LENGTH, MAX_RESULT_BYTES + STATEMENT_PREFIX.len()),
        ] {
            conn.set_limit(limit, bytes as i32).map_err(|error| map_error(&error))?;
        }
        let progress = handle.clone();
        conn.progress_handler(100, Some(move || progress.stopped())).map_err(|error| map_error(&error))?;
        conn.busy_timeout(BUSY_WAIT).map_err(|error| map_error(&error))?;
        for sql in SESSION_SETUP {
            accounting
                .statement(sql, &Default::default(), || conn.execute_batch(sql).map_err(|error| map_error(&error)))?;
        }
        handle.check()?;
        operation(&mut conn, path, handle, accounting)
    })();
    let result = match conn.close() {
        Ok(()) => (result, SourceShutdown::Quiescent),
        Err((_conn, _error)) => (Err(CollectionStop::CancellationUnconfirmed.error()), SourceShutdown::Unconfirmed),
    };
    *interruption.0.lock().expect("SQLite interruption owner") = None;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn fixture() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "culprit-file-owner-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        drop(Connection::open(&path).unwrap());
        path
    }
    #[derive(Default)]
    struct Observed {
        starts: std::sync::atomic::AtomicUsize,
        receipts: Arc<Mutex<Vec<SourceShutdown>>>,
    }

    impl FileReadObserver for Observed {
        fn partial_coverage(&self) {}

        fn reader_started(&self) -> FileReadObservation {
            self.starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let receipts = self.receipts.clone();
            FileReadObservation {
                checkpoint: Arc::new(|_, _| {}),
                settle: Box::new(move |shutdown| receipts.lock().unwrap().push(shutdown)),
            }
        }
    }

    #[tokio::test]
    async fn queued_deadline_starts_no_sql_and_does_not_fence_the_owner() {
        use std::sync::atomic::Ordering;
        let path = fixture();
        let observed = Arc::new(Observed::default());
        let reader = FileReader::with_observer(path.clone(), crate::DRIVER.owner().grammar(), Some(observed.clone()));
        let permit = reader.worker.acquire().await.unwrap();
        let result = reader
            .execute(Duration::from_millis(10), |_, _| -> Result<()> { panic!("queued expired work cannot start") })
            .await;
        assert!(result.is_err());
        assert_eq!(reader.shutdown(), SourceShutdown::Quiescent);
        assert_eq!(observed.starts.load(Ordering::SeqCst), 0);
        assert!(observed.receipts.lock().unwrap().is_empty());
        drop(permit);
        reader
            .execute(Duration::from_secs(1), |conn, _| {
                conn.query_row("/* culprit */ SELECT 1", [], |row| row.get::<_, u32>(0))
                    .map_err(|error| map_error(&error))
            })
            .await
            .unwrap();
        assert_eq!(observed.starts.load(Ordering::SeqCst), 1);
        assert_eq!(*observed.receipts.lock().unwrap(), [SourceShutdown::Quiescent]);
        std::fs::remove_file(path).unwrap();
    }
    #[tokio::test]
    async fn abandoning_a_worker_fences_all_provider_readers_until_its_file_is_closed() {
        let path = fixture();
        let reader = FileReader::new(path.clone());
        let worker = reader.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            worker.execute(Duration::from_secs(5),move |conn,_| {
            let _=started.send(());
            conn.query_row("/* culprit */ WITH RECURSIVE c(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM c WHERE x<10000000) SELECT sum(x) FROM c",[],|row|row.get::<_,i64>(0)).map_err(|error|map_error(&error))
        }).await
        });
        ready.await.unwrap();
        task.abort();
        let _ = task.await;
        let permit = tokio::time::timeout(Duration::from_secs(2), reader.worker.acquire()).await.unwrap().unwrap();
        assert_eq!(reader.shutdown(), SourceShutdown::Unconfirmed);
        drop(permit);
        assert!(reader.execute(Duration::from_secs(1), |_, _| Ok(())).await.is_err());
        std::fs::remove_file(path).unwrap();
    }
}
