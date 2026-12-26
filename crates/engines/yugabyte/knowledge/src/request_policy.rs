//! Where YugabyteDB shows what a request waits for, and why it can take so long.
use crate::family::request_words::{all_sessions, end_session};
use culprit_check_kit::request_policy::{LockWords, RequestPolicy};
use culprit_model::message;

pub const REQUEST_POLICY: RequestPolicy = RequestPolicy {
    waits_between_statements: false,
    long_request: |_| message!("incident.unanswered.ysql.long_request"),
    // The work of a tablet server for a request isn't always among the waits of its session.
    names_every_wait: false,
    locks: Some(LockWords {
        // `pg_blocking_pids` names nobody here, also while a session waits.
        holders: |_| message!("incident.unanswered.ysql.holders"),
        all_sessions,
        end_session,
    }),
};
