//! Where ClickHouse shows why a request can take so long.
use culprit_check_kit::request_policy::RequestPolicy;
use culprit_model::message;

pub const REQUEST_POLICY: RequestPolicy = RequestPolicy {
    waits_between_statements: false,
    long_request: |_| message!("incident.unanswered.clickhouse.long_request"),
    // Its process list says how far a query is, and never what it waits for.
    names_every_wait: false,
    locks: None,
};
