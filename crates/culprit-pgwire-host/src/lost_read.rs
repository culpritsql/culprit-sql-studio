//! Write down who a session is before its first read, and ask the server about one that was lost.
use crate::{Connector, NativeRead, ReadSession, rows::query_one};
use culprit_model::Result;
use culprit_pgwire::ObservedSession;
use culprit_protocol::{
    CollectionStop,
    lost_read::{ReadCheck, RecordedSession, RecordedSessions, SessionJournal},
};
use culprit_read::QuestionSessions;
use std::{sync::Arc, time::Duration};

/// For a statement that reads no table. The connection has a limit of its own.
const NAME_TIMEOUT: Duration = Duration::from_secs(5);

impl Connector {
    /// Name every session in this journal before its first read.
    pub fn journal_sessions(&self, journal: Arc<dyn SessionJournal>) {
        self.sessions.keep_in(journal);
    }

    /// `None` if the server doesn't say who the session is. It can still be read on, but nobody can ask about it later.
    pub(crate) async fn name_of(&self, session: &ObservedSession) -> Result<Option<RecordedSession>> {
        let policy = &self.policy().lost_read;
        for sql in (policy.identify)() {
            match tokio::time::timeout(NAME_TIMEOUT, query_one(session.client(), &sql)).await {
                Ok(Ok(row)) => {
                    let login = session.login_process().await;
                    return Ok(row.and_then(|row| (policy.session)(&row, login)));
                }
                Ok(Err(error)) if error.diagnostic().is_some_and(|diagnostic| diagnostic.native_code().is_some()) => {}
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

#[cfg(test)]
mod tests;
