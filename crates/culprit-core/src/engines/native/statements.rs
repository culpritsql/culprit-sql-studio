//! Keep statement counter identities, workload projection and internal retries under the same owner.
use culprit_model::workload::{
    family::RecordedInterval,
    share::{RankedStatements, RecognizedStatements},
};

/// The counters of one saved read.
pub type SavedCounters<'a> =
    culprit_evidence::original_projection::statements::CounterRoster<'a, crate::telemetry::TelemetryRecord>;

/// Finds the statements behind the work of one interval.
pub type RankStatements<'a> = &'a dyn Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>;

/// The workload, its coverage and the original measurements form one projection.
pub struct RetainedStatements {
    pub workload: Option<crate::Workload>,
    /// The ranking of an interval that has no workload, such as one in which nothing ran.
    pub ranked: Option<RankedStatements>,
    pub limitations: Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    pub partial: bool,
    pub query_evidence: culprit_evidence::original_projection::finding::StatementEvidence,
}

impl RetainedStatements {
    /// Counters have no evidence that only their engine knows.
    pub(crate) fn join(
        (workload, ranked): (Option<culprit_model::workload::Workload>, Option<RankedStatements>),
        (limitations, partial): (Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>, bool),
        query_evidence: culprit_evidence::original_projection::finding::StatementEvidence,
    ) -> culprit_model::Result<Self> {
        let workload = crate::WorkloadNative::default().join(workload)?;
        Ok(Self { workload, ranked, limitations, partial, query_evidence })
    }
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
        _counters: &'a SavedCounters<'a>,
        _originals: &[&'a crate::evidence::NativeProjection<'a>],
        _rank: RankStatements<'_>,
    ) -> culprit_model::Result<Option<RetainedStatements>> {
        Ok(None)
    }
}

impl NativeStatementCounters for super::Portable {}
