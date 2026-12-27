//! Where PostgreSQL shows what a request waits for, and why it can take so long.
use crate::family::request_words::{all_sessions, end_session};
use culprit_check_kit::request_policy::{LockWords, RequestPolicy};
use culprit_model::message;

pub const REQUEST_POLICY: RequestPolicy = RequestPolicy {
    waits_between_statements: false,
    long_request: |_| message!("incident.unanswered.postgres.long_request"),
    names_every_wait: true,
    locks: Some(LockWords {
        holders: |session| message!("incident.unanswered.postgres.holders", session = session),
        all_sessions,
        end_session,
    }),
};
