//! Ask a server about a read whose connection was lost, over a connection of its own.
use crate::{
    connect::{Connector, Scope},
    read::{QueryRead, ReadSession},
};
use culprit_mysql_knowledge::lost_read::Question;
use culprit_protocol::lost_read::{ReadCheck, RecordedSessions};
use culprit_read::QuestionSessions;
use std::sync::Arc;

pub(crate) async fn check(connector: &Connector, sessions: &RecordedSessions) -> ReadCheck {
    let question = match Question::new(sessions) {
        Ok(question) => question,
        Err(reason) => return ReadCheck::unknown(reason),
    };
    let own = Arc::new(QuestionSessions::default());
    let connector = Arc::new(connector.with_sessions(own.record()));
    let mut reader = ReadSession::new(connector, QuestionSessions::budget(), Scope::Server);
    let (sql, parameters, rows) = question.read();
    let asked = reader.read(&sql, parameters, rows).await;
    let asked = asked.and_then(|rows| question.answer(own.sessions().known.last(), &rows));
    own.check(reader.close().await, asked)
}
