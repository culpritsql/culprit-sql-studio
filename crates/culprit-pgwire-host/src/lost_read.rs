//! Write down who a session is before its first read, and ask the server about one that was lost.
use crate::{Connector, NativeRead, ReadSession, rows::query_one};
use culprit_model::{
    Error, Result,
    error::{DatabaseFailure, FailureClass},
};
use culprit_pgwire::rows::SimpleQuery;
use culprit_protocol::{
    CollectionStop,
    lost_read::{ReadCheck, RecordedSession, RecordedSessions, SessionJournal},
};
use culprit_read::QuestionSessions;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

/// For a statement that reads no table. The connection has a limit of its own.
const NAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether the session already has the settings that its reads run under.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Setup {
    Done,
    Follows,
}

impl Connector {
    /// Name every session in this journal before its first read.
    pub fn journal_sessions(&self, journal: Arc<dyn SessionJournal>) {
        self.sessions.keep_in(journal);
    }

    /// Write down who the session is, before its first read. `login` is the process ID that the login was answered with.
    pub(crate) async fn write_down(&self, client: &impl SimpleQuery, login: Option<i32>, setup: Setup) -> Result<()> {
        let Some(journal) = self.sessions.journal() else { return Ok(()) };
        let session = self.name_of(client, login).await?;
        let session = match setup {
            Setup::Done => session,
            // The limit that it reports now is replaced before the first read.
            Setup::Follows => session.map(|session| session.with_limit(None)),
        };
        journal.opened(session).await
    }

    /// `None` if the server doesn't say who the session is. It can still be read on, but nobody can ask about it later.
    async fn name_of(&self, client: &impl SimpleQuery, login: Option<i32>) -> Result<Option<RecordedSession>> {
        let policy = &self.policy().lost_read;
        let refused = self.refused_names.load(Ordering::Relaxed);
        for (index, sql) in (policy.identify)().iter().enumerate().skip(refused) {
            match tokio::time::timeout(NAME_TIMEOUT, query_one(client, sql)).await {
                Ok(Ok(row)) => return Ok(row.and_then(|row| (policy.session)(&row, login))),
                Ok(Err(error)) if error.diagnostic().is_some_and(|diagnostic| diagnostic.native_code().is_some()) => {
                    if refused_for_good(&error) {
                        self.refused_names.fetch_max(index + 1, Ordering::Relaxed);
                    }
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => {
                    self.fence.mark_uncertain();
                    return Err(CollectionStop::CancellationUnconfirmed.error());
                }
            }
        }
        Ok(None)
    }

    /// Ask the server about these sessions, over a connection of its own.
    pub async fn check_lost_read(&self, lost: &RecordedSessions) -> ReadCheck {
        let own = Arc::new(QuestionSessions::default());
        let mut connector = self.clone();
        connector.sessions = own.record();
        let mut reader = ReadSession::new(connector, QuestionSessions::budget());
        let asked = (self.policy().lost_read.ask)(&mut reader, lost).await;
        own.check(reader.close().await, asked)
    }
}

/// A missing right or function stays missing until somebody changes the server.
fn refused_for_good(error: &Error) -> bool {
    matches!(
        error.diagnostic().and_then(|diagnostic| diagnostic.class.as_ref()),
        Some(FailureClass::Database { kind: DatabaseFailure::Permission | DatabaseFailure::MissingObject, .. })
    )
}

#[cfg(test)]
mod tests;
