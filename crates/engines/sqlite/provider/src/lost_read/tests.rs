use super::*;
use crate::read::FileReader;
use culprit_protocol::lost_read::StatementKind;
use culprit_read::QuestionSessions;
use std::{
    sync::{Mutex, mpsc},
    time::Duration,
};

/// The record of one operation. It is locked as long as anybody holds `lock`.
#[derive(Default)]
struct Journal {
    lock: Mutex<Option<Arc<()>>>,
    sessions: QuestionSessions,
    writes: Mutex<u32>,
}

#[async_trait::async_trait]
impl SessionJournal for Journal {
    async fn opening(&self) -> Result<()> {
        *self.writes.lock().unwrap() += 1;
        self.sessions.opening().await
    }
    async fn opened(&self, session: Option<RecordedSession>) -> Result<()> {
        self.sessions.opened(session).await
    }
    async fn sending(&self, _: &RecordedSession, _: StatementKind) -> Result<()> {
        unreachable!("a file has no server that would end a statement")
    }
    fn login_failed(&self) {
        unreachable!("a file has no login")
    }
    fn names(&self, session: &RecordedSession) -> bool {
        self.sessions.names(session)
    }
    fn waited(&self) -> Duration {
        self.sessions.waited()
    }
    fn lock(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        Some(self.lock.lock().unwrap().clone()?)
    }
}

const ENDED: ReadCheck =
    ReadCheck { end: ReadEnd::Ended, lost: RecordedSessions { opening: 0, logins: 0, known: vec![], unnamed: false } };

#[tokio::test]
async fn a_slow_disk_under_the_record_costs_the_read_none_of_its_time() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let reader = FileReader::new(file.path().into());
    reader.journal_reads(culprit_read::slow_record::SlowRecord::taking(Duration::from_millis(2_500)));
    reader.execute(Duration::from_secs(2), |_, _| Ok(())).await.unwrap();
}

#[tokio::test]
async fn a_read_keeps_its_record_locked_until_its_thread_has_closed_the_file() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let reader = FileReader::new(file.path().into());
    let journal = Arc::new(Journal::default());
    let operation = Arc::new(());
    *journal.lock.lock().unwrap() = Some(operation.clone());
    let locked = Arc::downgrade(&operation);
    reader.journal_reads(journal.clone());
    let limit = Duration::from_secs(10);
    for _ in 0..2 {
        reader.execute(limit, |_, _| Ok(())).await.unwrap();
    }
    assert_eq!(*journal.writes.lock().unwrap(), 1, "one record is enough for all reads of an operation");
    assert_eq!(locked.strong_count(), 2, "a read that has ended keeps no lock");

    let (started, running) = tokio::sync::oneshot::channel();
    let (finish, finished) = mpsc::channel::<()>();
    let abandoned = tokio::spawn(async move {
        let read = move |_: &mut rusqlite::Connection, _: &std::path::Path| {
            started.send(()).unwrap();
            finished.recv().unwrap();
            Ok(())
        };
        reader.execute(limit, read).await
    });
    running.await.unwrap();
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    // The operation is over, but its record still belongs to the thread that reads.
    drop((journal.lock.lock().unwrap().take(), operation));
    assert_eq!(locked.strong_count(), 1);
    finish.send(()).unwrap();
    let closed = async {
        while locked.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(limit, closed).await.expect("the thread gives the record back");
    assert_eq!(check(&journal.sessions.sessions()), ENDED);
}

#[tokio::test]
async fn nothing_is_read_for_an_operation_that_is_over() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let reader = FileReader::new(file.path().into());
    reader.journal_reads(Arc::new(Journal::default()));
    let read = reader.execute(Duration::from_secs(10), |_, _| -> Result<()> { panic!("this read has no record") });
    assert_eq!(CollectionStop::from_error(&read.await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(reader.shutdown(), culprit_protocol::SourceShutdown::Quiescent);
}

#[test]
fn only_a_record_of_a_thread_with_the_lock_says_that_it_ended() {
    let sessions = |known: &[&str], unnamed| RecordedSessions {
        opening: 1,
        logins: 0,
        known: known.iter().map(|name| RecordedSession::new(name.to_string()).unwrap()).collect(),
        unnamed,
    };
    assert_eq!(check(&sessions(&[], false)), ENDED, "no file was opened yet");
    assert_eq!(check(&sessions(&[THREAD], false)), ENDED);
    let unnamed = ReadCheck::unknown(EndUnknown::Unnamed);
    assert_eq!(check(&sessions(&[THREAD], true)), unnamed);
    assert_eq!(check(&sessions(&[THREAD, "something else"], false)), unnamed);
}
