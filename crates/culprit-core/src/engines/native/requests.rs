//! Interpret native page counters, waits and job context for active requests.

pub trait NativeRequests: Send + Sync {
    /// Only owners with a request-scoped page counter may interpret a live value.
    fn explain_pages(&self, _pages: &str) -> culprit_model::Result<crate::actual::RequestPageReport> {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }

    fn observe_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        observation.record(None, []);
    }

    fn reports_sql_agent_step(&self) -> bool {
        false
    }

    /// Whether the server still knows a statement by its name after the request that ran it is over. Every engine says
    /// so itself, because a question about an ended wait is only worth its load if the answer can be yes.
    fn knows_statements_by_name(&self) -> bool;

    /// Whether a request can still wait after its last statement has ended.
    fn waits_between_statements(&self) -> bool {
        false
    }
}

impl NativeRequests for super::Portable {
    fn knows_statements_by_name(&self) -> bool {
        false
    }
}
