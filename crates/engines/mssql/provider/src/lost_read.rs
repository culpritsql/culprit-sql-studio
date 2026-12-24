//! Ask a server about a read whose connection was lost, over connections of its own.
use crate::{conn::Pool, read::ReadSession};
use culprit_model::ErrorCode;
use culprit_mssql_knowledge::{lost_read::Question, session::ReadError};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSessions},
};
use std::{sync::Arc, time::Duration};

const STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);
/// Two logins and one statement. Other servers wait for this answer.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) async fn check(pool: Arc<Pool>, sessions: &RecordedSessions) -> ReadCheck {
    let question = match Question::new(sessions) {
        Ok(question) => question,
        Err(reason) => return ReadCheck::unknown(reason),
    };
    let mut own = RecordedSessions::default();
    let asked = tokio::time::timeout(TOTAL_TIMEOUT, ask(&pool, &question, &mut own)).await;
    if pool.source_shutdown() == SourceShutdown::Unconfirmed {
        // Now nobody knows whether these two still run either, so they have to end as well.
        return ReadCheck { end: ReadEnd::Unknown(EndUnknown::NoAnswer), lost: own };
    }
    match asked {
        Ok(Ok(end)) => ReadCheck { end, lost: RecordedSessions::default() },
        Ok(Err(error)) if is_refused(&error) => ReadCheck::unknown(EndUnknown::Hidden),
        _ => ReadCheck::unknown(EndUnknown::NoAnswer),
    }
}

fn is_refused(error: &ReadError) -> bool {
    matches!(error, ReadError::Source(error) if error.code == ErrorCode::PermissionDenied)
}

async fn ask(
    pool: &Arc<Pool>,
    question: &Question,
    own: &mut RecordedSessions,
) -> culprit_mssql_knowledge::session::ReadResult<ReadEnd> {
    own.opening = 1;
    let control = pool.connect_for_statistics().await?;
    own.opening = 0;
    let Some(control_identity) = control.identity().cloned() else { return Ok(ReadEnd::Unknown(EndUnknown::Hidden)) };
    own.add(control_identity.record());

    let budget = CollectionBudget {
        statement_timeout_ms: STATEMENT_TIMEOUT.as_millis() as u32,
        total_timeout_ms: TOTAL_TIMEOUT.as_millis() as u32,
        ..Default::default()
    };
    let mut reader = ReadSession::new(pool.clone(), budget);
    let (sql, parameters, rows) = question.read(&control_identity);
    own.opening = 1;
    let rows = reader.query(sql, parameters, rows).await;
    let probe = reader.session_identity().cloned();
    if let Some(probe) = &probe {
        own.opening = 0;
        own.add(probe.record());
    }
    // The pool remembers a close that nobody confirmed, and `check` asks the pool.
    let _ = reader.close().await;
    drop(control);
    match (rows?, probe) {
        (rows, Some(probe)) => Ok(question.answer(&probe, &control_identity, &rows)?),
        (_, None) => Ok(ReadEnd::Unknown(EndUnknown::Hidden)),
    }
}

#[cfg(test)]
mod tests;
