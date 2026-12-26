//! What a question may still do on its session after one of its statements ran into a time limit.
//!
//! A question proves at its end that it held one session all the time. So the session stays once SQL Server has confirmed
//! the stop, also if nothing more is asked. Without that confirmation there is no session, and the question has failed.
use super::{QueryDispatch, ReadError, ReadResult, ReadSession, TimeLimit};
use culprit_mssql_knowledge::row::{integer, only};
use culprit_mssql_knowledge::session::TRANSACTION_COUNT;
use culprit_protocol::CollectionStop;

/// The answer needs no table and no lock. If it takes longer than this, the server is too slow for another question.
const ANSWER_LIMIT_MS: u32 = 500;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum AfterStop {
    /// No statement was stopped.
    #[default]
    Nothing,
    /// One statement took longer than each of them may. Nobody knows yet whether it left a transaction open.
    Unproven,
    /// The session was clean after that stop, and the question goes on.
    GoesOn,
    /// Nothing more is asked, and the session closes at the end of the question. A server that was too slow twice isn't
    /// asked a third time.
    Ended,
}

impl AfterStop {
    pub(super) fn stopped_at(self, limit: TimeLimit) -> Self {
        match (self, limit) {
            (Self::Nothing, TimeLimit::Statement) => Self::Unproven,
            _ => Self::Ended,
        }
    }
}

impl ReadSession {
    /// The first statement after a stop asks SQL Server for the state of the session. It counts like every other one.
    pub(super) async fn prove_no_transaction(&mut self) -> ReadResult<()> {
        if self.after_stop != AfterStop::Unproven {
            return Ok(());
        }
        let limit = self.budget.statement_timeout_ms;
        self.budget.statement_timeout_ms = limit.min(ANSWER_LIMIT_MS);
        let answer = self.run(TRANSACTION_COUNT, vec![], 1, QueryDispatch::Monitoring).await;
        self.budget.statement_timeout_ms = limit;
        let open = answer.and_then(|rows| Ok(integer(only(&rows)?, "open_transactions")?));
        if matches!(open, Ok(0)) {
            self.after_stop = AfterStop::GoesOn;
            return Ok(());
        }
        self.after_stop = AfterStop::Ended;
        open.and(Err(ReadError::Stopped(CollectionStop::TimedOut)))
    }
}

#[cfg(test)]
mod tests;
