//! Did a read end that nobody waited for? SQLite has no server to ask. A thread of the collector reads the file, and the
//! read has ended when that thread has closed the file or the collector's process is gone.
//!
//! The thread keeps the operation's record locked until then, and the lock ends with the process. Whoever gets that lock
//! after the operation knows that every read in the record has ended.
use culprit_model::Result;
use culprit_protocol::{
    CollectionStop,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSession, RecordedSessions, SessionJournal},
};
use std::{any::Any, sync::Arc};

/// Every read of a file has the same name, because the lock says everything else.
const THREAD: &str = "thread-with-the-lock";

fn thread() -> Option<RecordedSession> {
    RecordedSession::new(THREAD.into())
}

/// Write down that a thread is about to read the file. It has to keep what this returns until it has closed the file.
pub(crate) async fn record(journal: &dyn SessionJournal) -> Result<Arc<dyn Any + Send + Sync>> {
    if !thread().is_some_and(|thread| journal.names(&thread)) {
        journal.opening().await?;
        journal.opened(thread()).await?;
    }
    journal.lock().ok_or_else(|| CollectionStop::SourceChanged.error())
}

/// Only for a caller that got the lock on this record after its operation was over.
pub fn check(sessions: &RecordedSessions) -> ReadCheck {
    let locked = |session: &RecordedSession| session.as_str() == THREAD;
    if sessions.unnamed || !sessions.known.iter().all(locked) {
        return ReadCheck::unknown(EndUnknown::Unnamed);
    }
    ReadCheck { end: ReadEnd::Ended, lost: RecordedSessions::default() }
}

#[cfg(test)]
mod tests;
