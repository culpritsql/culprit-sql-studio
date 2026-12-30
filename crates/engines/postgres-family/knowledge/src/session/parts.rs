//! What a finished answer gets on top. Each part is a query of its own, and its error costs nothing else.
use super::refused_only_this_statement;
use culprit_model::Result;
use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};

#[derive(Default)]
pub struct Parts {
    missing: Vec<MissingPart>,
}

impl Parts {
    pub async fn ask<T>(&mut self, part: AnswerPart, read: impl Future<Output = Result<T>>) -> Result<Option<T>> {
        let reason = if self.has_lost_its_session() {
            MissingReason::NotInTime
        } else {
            match read.await {
                Ok(answer) => return Ok(Some(answer)),
                Err(error) => MissingReason::of(error, refused_only_this_statement)?,
            }
        };
        self.missing.push(MissingPart { part, reason });
        Ok(None)
    }

    /// The session may have ended with the query that ran out of time, and another one doesn't have to be the same server.
    pub fn has_lost_its_session(&self) -> bool {
        self.missing.iter().any(|one| one.reason == MissingReason::NotInTime)
    }

    pub fn into_missing(self) -> Vec<MissingPart> {
        self.missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        Error, ErrorCode,
        error::{DatabaseCode, DatabaseFailure},
    };
    use culprit_protocol::CollectionStop;

    fn refused() -> Error {
        Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state("42P01"))
    }

    #[tokio::test]
    async fn a_refused_part_costs_only_itself_and_a_late_one_every_part_after_it() {
        let mut parts = Parts::default();
        assert_eq!(parts.ask(AnswerPart::Locks, async { Err::<u8, _>(refused()) }).await.unwrap(), None);
        assert!(!parts.has_lost_its_session());
        assert_eq!(parts.ask(AnswerPart::LockTaker, async { Ok(7) }).await.unwrap(), Some(7));
        let late = async { Err::<u8, _>(CollectionStop::TimedOut.error()) };
        assert_eq!(parts.ask(AnswerPart::Statements, late).await.unwrap(), None);
        assert!(parts.has_lost_its_session());
        let never_asked = async { panic!("the session is gone") };
        assert_eq!(parts.ask::<u8>(AnswerPart::Progress, never_asked).await.unwrap(), None);
        let missing = |part, reason| MissingPart { part, reason };
        assert_eq!(
            parts.into_missing(),
            [
                missing(AnswerPart::Locks, MissingReason::Refused { code: ErrorCode::QueryFailed }),
                missing(AnswerPart::Statements, MissingReason::NotInTime),
                missing(AnswerPart::Progress, MissingReason::NotInTime),
            ]
        );
    }

    #[tokio::test]
    async fn an_error_that_leaves_the_server_unknown_ends_the_whole_answer() {
        let mut parts = Parts::default();
        let stop = CollectionStop::SourceChanged;
        let error = parts.ask(AnswerPart::Locks, async { Err::<u8, _>(stop.error()) }).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), stop);
    }
}
