//! The connections of one provider say who they are before they read, and a question about a lost read does so too.
use culprit_model::{ErrorCode, Result};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSession, RecordedSessions, SessionJournal, StatementKind},
};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// The record of the running operation, shared by all connections of one provider. Without an operation that keeps a
/// record, no server is asked who a session is.
#[derive(Clone, Default)]
pub struct SessionRecord(Arc<Mutex<Option<Arc<dyn SessionJournal>>>>);

impl SessionRecord {
    /// From here on, no read starts on a session that this journal doesn't name.
    pub fn keep_in(&self, journal: Arc<dyn SessionJournal>) {
        *lock(&self.0) = Some(journal);
    }
    pub fn journal(&self) -> Option<Arc<dyn SessionJournal>> {
        lock(&self.0).clone()
    }
}

/// The sessions of a question about a lost read. The host adds them to its record if they are lost as well.
#[derive(Default)]
pub struct QuestionSessions(Mutex<RecordedSessions>);

impl QuestionSessions {
    /// For a login and one statement. Other servers wait for this answer.
    pub fn budget() -> CollectionBudget {
        CollectionBudget { statement_timeout_ms: 5_000, total_timeout_ms: 15_000, ..Default::default() }
    }

    /// A record of its own for the connections of one question.
    pub fn record(self: &Arc<Self>) -> SessionRecord {
        SessionRecord(Arc::new(Mutex::new(Some(self.clone()))))
    }

    pub fn sessions(&self) -> RecordedSessions {
        lock(&self.0).clone()
    }

    /// `shutdown` is the state of the question's own connections after they were closed.
    pub fn check(&self, shutdown: SourceShutdown, asked: Result<ReadEnd>) -> ReadCheck {
        if shutdown == SourceShutdown::Unconfirmed {
            // Nobody knows whether these still run either, so they have to end as well.
            return ReadCheck { end: ReadEnd::Unknown(EndUnknown::NoAnswer), lost: self.sessions() };
        }
        match asked {
            Ok(end) => ReadCheck { end, lost: RecordedSessions::default() },
            Err(error) if error.code == ErrorCode::PermissionDenied => ReadCheck::unknown(EndUnknown::Hidden),
            Err(_) => ReadCheck::unknown(EndUnknown::NoAnswer),
        }
    }
}

#[async_trait::async_trait]
impl SessionJournal for QuestionSessions {
    async fn opening(&self) -> Result<()> {
        lock(&self.0).opening += 1;
        Ok(())
    }
    async fn opened(&self, session: Option<RecordedSession>) -> Result<()> {
        let mut sessions = lock(&self.0);
        sessions.opening = sessions.opening.saturating_sub(1);
        sessions.add(session);
        Ok(())
    }
    async fn sending(&self, session: &RecordedSession, kind: StatementKind) -> Result<()> {
        lock(&self.0).send(session, kind);
        Ok(())
    }
    /// The next question tries again, and none of them may keep the lost read from ending at its limit.
    fn login_failed(&self) {
        let mut sessions = lock(&self.0);
        if sessions.opening > 0 {
            sessions.opening -= 1;
            sessions.logins += 1;
        }
    }
    fn names(&self, session: &RecordedSession) -> bool {
        lock(&self.0).names(session)
    }
    /// It is kept in memory.
    fn waited(&self) -> Duration {
        Duration::ZERO
    }
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::Error;
    use culprit_protocol::lost_read::{EndsAtLimit, StatementLimit};

    fn failed(code: ErrorCode) -> Result<ReadEnd> {
        Err(Error::new(code, String::new()))
    }

    #[tokio::test]
    async fn connections_of_a_question_that_may_still_run_join_the_lost_ones() {
        let question = Arc::new(QuestionSessions::default());
        let record = question.record();
        let journal = record.clone().journal().expect("every clone shares the record");
        journal.opening().await.unwrap();
        journal.opening().await.unwrap();
        let name = RecordedSession::new("7".into()).unwrap();
        journal.opened(Some(name.clone())).await.unwrap();
        assert!(journal.names(&name));

        let lost = question.check(SourceShutdown::Unconfirmed, Ok(ReadEnd::Ended));
        assert_eq!(lost.end, ReadEnd::Unknown(EndUnknown::NoAnswer), "its own connections may still run");
        assert_eq!((lost.lost.opening, lost.lost.known, lost.lost.unnamed), (1, vec![name], false));

        let quiet = |asked| question.check(SourceShutdown::Quiescent, asked);
        assert_eq!(quiet(Ok(ReadEnd::Ended)), ReadCheck { end: ReadEnd::Ended, lost: Default::default() });
        assert_eq!(quiet(failed(ErrorCode::PermissionDenied)), ReadCheck::unknown(EndUnknown::Hidden));
        assert_eq!(quiet(failed(ErrorCode::ConnectionFailed)), ReadCheck::unknown(EndUnknown::NoAnswer));
    }

    #[tokio::test]
    async fn a_question_whose_login_never_ended_leaves_nothing_that_could_run() {
        let limit = StatementLimit { session: 7, ends: EndsAtLimit::Select, statement_ms: 5_000, sending_ms: 0 };
        let name = RecordedSession::new("7".into()).unwrap().with_limit(Some(limit));
        let question = QuestionSessions::default();
        question.opening().await.unwrap();
        question.opened(Some(name.clone())).await.unwrap();
        question.sending(&name, StatementKind::Select).await.unwrap();
        assert!(question.sessions().longest_statement().is_some());
        question.opening().await.unwrap();
        assert_eq!(
            question.sessions().longest_statement(),
            None,
            "a statement may run on the connection that is set up"
        );
        question.login_failed();
        assert_eq!((question.sessions().opening, question.sessions().logins), (0, 1));
        assert!(question.sessions().longest_statement().is_some());
        question.login_failed();
        assert_eq!(question.sessions().logins, 1, "no other connection was opening");
    }

    #[test]
    fn a_provider_without_an_operation_has_no_record() {
        assert!(SessionRecord::default().journal().is_none());
    }
}
