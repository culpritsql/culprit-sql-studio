//! Keep statement counter identities, workload projection and internal retries under the same owner.

/// The workload, its coverage and the original measurements form one projection.
pub struct RetainedStatements {
    pub workload: Option<crate::Workload>,
    pub limitations: Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    pub partial: bool,
    pub query_evidence: culprit_evidence::original_projection::finding::StatementEvidence,
}

pub trait NativeStatementCounters: Send + Sync {
    /// Source-owned native statement qualifiers may identify a compute member. A scope label, endpoint or query
    /// identifier alone cannot supply that identity; the enclosing read must independently qualify its epoch.
    fn member(
        &self,
        _identity: &culprit_model::identity::NativeQueryIdentity,
    ) -> Option<culprit_model::identity::SharedResourceIdentity> {
        None
    }

    /// Only a native measurement owner can publish a retry breakdown and its associated metrics.
    fn retries(
        &self,
        _point: &culprit_protocol::StatementPoint<'_>,
    ) -> Option<(crate::StatementRetryCounts, Vec<culprit_model::Metric>)> {
        None
    }

    /// Project guarded retained statement-counter points joined with same-owner SQL definitions.
    fn project_retained<'a>(
        &self,
        _counters: &'a culprit_evidence::original_projection::statements::CounterRoster<
            'a,
            crate::telemetry::TelemetryRecord,
        >,
        _originals: &[&'a crate::evidence::NativeProjection<'a>],
    ) -> culprit_model::Result<Option<RetainedStatements>> {
        Ok(None)
    }
}

impl NativeStatementCounters for super::Portable {}
