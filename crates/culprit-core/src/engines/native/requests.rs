//! Interpret native page counters and job context for active requests.

pub trait NativeRequests: Send + Sync {
    /// Only owners with a request-scoped page counter may interpret a live value.
    fn explain_pages(&self, _pages: &str) -> culprit_model::Result<crate::actual::RequestPageReport> {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }

    fn reports_sql_agent_step(&self) -> bool {
        false
    }
}

impl NativeRequests for super::Portable {}
