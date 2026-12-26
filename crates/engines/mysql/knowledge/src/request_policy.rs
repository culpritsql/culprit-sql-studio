//! Where MySQL and MariaDB show what a request waits for, and why it can take so long.
use culprit_check_kit::request_policy::{LockWords, RequestPolicy};
use culprit_model::message;

pub const REQUEST_POLICY: RequestPolicy = RequestPolicy {
    waits_between_statements: false,
    long_request: |request| message!("incident.unanswered.mysql.long_request", session = request.session),
    // The state of a thread names what it does, and only some of the states are waits.
    names_every_wait: false,
    locks: Some(LockWords {
        holders: |_| message!("incident.unanswered.mysql.holders"),
        all_sessions: || message!("incident.unanswered.mysql.all_sessions"),
        end_session: || message!("incident.unanswered.mysql.end_session"),
    }),
};
