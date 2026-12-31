//! What a person reads about a statement of their own that didn't get to its end: who ended it, when, and what it left.
use crate::{
    Error,
    error::{DatabaseFailure, ErrorDetail, FailureClass},
    error_detail::CollectionStop,
    format::duration,
    i18n::Message,
    message,
};
use std::time::{Duration, Instant};

/// What an ended statement left in the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftBehind {
    /// It could only read.
    OnlyRead,
    /// The server's answer proves that it rolled the statement's transaction back. Something that the statement did over a
    /// connection of its own, for example in a trigger, isn't part of that.
    RolledBack,
    /// The answer doesn't show it, for example because the change can have been done already.
    Unknown,
}

/// A statement of a person that has just been sent, and the time that it may take.
#[derive(Clone, Copy, Debug)]
pub struct PersonsStatement {
    limit: Duration,
    sent: Instant,
}

impl PersonsStatement {
    pub fn sent_now(limit: Duration) -> Self {
        Self { limit, sent: Instant::now() }
    }

    /// `error` in words that say who ended the statement, after how long, and what it left. `by_server`: the engine says with
    /// it that it ended a running statement, at its limit or because somebody asked for that. Any other error keeps its words.
    pub fn ended(self, error: Error, by_server: bool, left: LeftBehind) -> Error {
        let ran = self.sent.elapsed();
        match error.detail {
            Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)) => {
                let error = error.with_message(message!("model.statement_end.stopped"));
                // Whoever stopped a read of their own needs no advice.
                if left == LeftBehind::OnlyRead { error } else { error.with_hint(left.hint()) }
            }
            Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)) => {
                // The time that Culprit gives it includes connecting, so a slow connection leaves the statement less.
                let after = shown(ran.min(self.limit));
                error.with_message(message!("model.statement_end.out_of_time", after = after)).with_hint(left.hint())
            }
            None if by_server => self.ended_by_server(error, ran, left),
            _ => error,
        }
    }

    fn ended_by_server(self, error: Error, ran: Duration, left: LeftBehind) -> Error {
        let Some(FailureClass::Database { kind, code: Some(code) }) = error.diagnostic().and_then(|it| it.class) else {
            return error;
        };
        let is_out_of_time = match kind {
            DatabaseFailure::Timeout => true,
            DatabaseFailure::Cancelled => false,
            // The engine has one code for both. It counts from the moment when the statement arrives there, so its limit is
            // never over before ours.
            _ => ran >= self.limit,
        };
        let (kind, message) = if is_out_of_time {
            let after = shown(ran.min(self.limit));
            let words = message!("model.statement_end.out_of_time_on_server", after = after, code = code.to_string());
            (DatabaseFailure::Timeout, words)
        } else {
            let after = shown(ran);
            let words = message!("model.statement_end.stopped_on_server", after = after, code = code.to_string());
            (DatabaseFailure::Cancelled, words)
        };
        let class = FailureClass::Database { kind, code: Some(code) };
        error.with_class(class).with_message(message).with_hint(left.hint())
    }
}

fn shown(time: Duration) -> String {
    duration(time.as_secs_f64() * 1000.0)
}

impl LeftBehind {
    fn hint(self) -> Message {
        match self {
            Self::OnlyRead => message!("model.statement_end.only_read"),
            Self::RolledBack => message!("model.statement_end.rolled_back"),
            Self::Unknown => message!("model.statement_end.may_have_written"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorCode, error::DatabaseCode};

    const LIMIT: Duration = Duration::from_secs(30);

    fn words(error: &Error) -> String {
        [Some(&error.message), error.hint.as_ref()].into_iter().flatten().cloned().collect::<Vec<_>>().join(" ")
    }

    /// As if it had been sent that long ago.
    fn after(ran: Duration) -> PersonsStatement {
        PersonsStatement { limit: LIMIT, sent: Instant::now().checked_sub(ran).unwrap() }
    }

    fn ended_there(kind: DatabaseFailure, code: Option<DatabaseCode>) -> Error {
        Error::database(ErrorCode::Timeout, kind, code)
    }

    #[test]
    fn a_person_reads_who_ended_the_statement_and_what_it_left() {
        use CollectionStop::{Cancelled, TimedOut};
        use LeftBehind::{OnlyRead, RolledBack, Unknown};
        let rolled_back = "The server rolled this statement back. Only what it did outside its own transaction can remain, for \
                           example on another server.";
        let check = "The change may have been made, all of it or a part. Check that before you run it again.";
        let narrow = "Use a more selective query, or try again.";
        let stopped = "The statement was stopped before it had finished.";
        let late = "The statement was still running after 30.0 s, so Culprit stopped it.";
        for (stop, left, expected) in [
            (Cancelled, OnlyRead, stopped.to_owned()),
            (Cancelled, RolledBack, format!("{stopped} {rolled_back}")),
            (Cancelled, Unknown, format!("{stopped} {check}")),
            (TimedOut, OnlyRead, format!("{late} {narrow}")),
            (TimedOut, RolledBack, format!("{late} {rolled_back}")),
            (TimedOut, Unknown, format!("{late} {check}")),
        ] {
            let told = after(LIMIT + Duration::from_secs(1)).ended(stop.error(), false, left);
            assert_eq!(words(&told), expected, "{stop:?}");
            assert_eq!(CollectionStop::from_error(&told), stop, "only the words are others");
        }
        use DatabaseFailure as Kind;
        let short = Duration::from_secs(12);
        let (both, limit, asked) =
            (DatabaseCode::sql_state("57014"), Some(DatabaseCode::Number(3024)), Some(DatabaseCode::Number(1317)));
        for (ran, said, code, kind, expected) in [
            (
                LIMIT,
                Kind::Other,
                both,
                Kind::Timeout,
                "was still running after 30.0 s, so the server stopped it (code 57014).",
            ),
            // The statement can have a shorter limit of its own.
            (
                short,
                Kind::Timeout,
                limit,
                Kind::Timeout,
                "was still running after 12.0 s, so the server stopped it (code 3024).",
            ),
            (short, Kind::Other, both, Kind::Cancelled, "12.0 s (code 57014). Somebody may have cancelled it there."),
            (
                LIMIT,
                Kind::Cancelled,
                asked,
                Kind::Cancelled,
                "30.0 s (code 1317). Somebody may have cancelled it there.",
            ),
        ] {
            let told = after(ran).ended(ended_there(said, code), true, RolledBack);
            let start =
                if kind == Kind::Timeout { "The statement " } else { "The server stopped the statement after " };
            assert_eq!(words(&told), format!("{start}{expected} {rolled_back}"));
            assert_eq!(told.diagnostic().unwrap().class, Some(FailureClass::Database { kind, code }));
        }
    }

    #[test]
    fn an_error_that_nobody_caused_from_outside_keeps_its_words() {
        for error in [
            CollectionStop::CancellationUnconfirmed.error(),
            Error::invalid("bad statement"),
            Error::database(ErrorCode::QueryFailed, DatabaseFailure::Syntax, DatabaseCode::sql_state("42601")),
        ] {
            let before = words(&error);
            assert_eq!(words(&after(LIMIT).ended(error, false, LeftBehind::Unknown)), before);
        }
    }
}
