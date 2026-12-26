//! Where SQL Server shows what a request waits for, and what a login needs to see it.
use culprit_check_kit::request_policy::{LockWords, RequestPolicy};
use culprit_model::message;

pub const REQUEST_POLICY: RequestPolicy = RequestPolicy {
    waits_between_statements: true,
    long_request: |request| {
        if request.is_compiling {
            // It has no plan yet, so there is nothing to compare.
            message!("incident.unanswered.mssql.action.compilation")
        } else {
            message!("incident.unanswered.mssql.long_request")
        }
    },
    names_every_wait: true,
    locks: Some(LockWords {
        holders: |_| message!("incident.unanswered.mssql.holders"),
        all_sessions: || message!("incident.unanswered.mssql.all_sessions"),
        end_session: || message!("incident.unanswered.mssql.end_session"),
    }),
};
