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

    /// What a reader has to know when the server named the text of the request, but no statement in it.
    fn without_statement(
        &self,
        _request: &crate::telemetry::ActivityObservation,
    ) -> Option<culprit_model::i18n::Message> {
        None
    }

    /// Whether a request can still wait after its last statement has ended.
    fn waits_between_statements(&self) -> bool {
        false
    }
}

impl NativeRequests for super::Portable {}
