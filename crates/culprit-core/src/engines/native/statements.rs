//! The retries that an engine counts inside its own statements.

pub trait NativeStatementCounters: Send + Sync {
    /// Only a native measurement owner can publish a retry breakdown and its associated metrics.
    fn retries(
        &self,
        _point: &culprit_protocol::StatementPoint<'_>,
    ) -> Option<(crate::StatementRetryCounts, Vec<culprit_model::Metric>)> {
        None
    }
}

impl NativeStatementCounters for super::Portable {}
