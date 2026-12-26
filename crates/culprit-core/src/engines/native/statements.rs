//! Keep statement counter identities, workload projection and internal retries under the same owner.
use crate::evidence::{NativeProjection, NativeRange};
use culprit_check_kit::statement_report::{CountedServer, CounterPoint, Population};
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
        _originals: &[&'a NativeProjection<'a>],
        _rank: RankStatements<'_>,
    ) -> culprit_model::Result<Option<RetainedStatements>> {
        Ok(None)
    }
}

impl NativeStatementCounters for super::Portable {}

/// The report of one read of the counters. `costs` puts the work that only this engine counts into the native union.
pub(in crate::engines) fn project_counters<'a, Server: CountedServer>(
    counters: &'a SavedCounters<'a>,
    originals: &[&'a NativeProjection<'a>],
    rank: RankStatements<'_>,
    costs: impl Fn(Server::Costs) -> crate::NativeQueryCosts,
) -> culprit_model::Result<Option<RetainedStatements>> {
    let Some(point) = counters.capture().and_then(CounterPoint::<Server>::guarded) else { return Ok(None) };
    let Some(selected) = counters.definitions::<NativeRange>(originals)? else { return Ok(None) };
    let preceding = selected.preceding().and_then(|roster| roster.capture()).and_then(CounterPoint::guarded);
    let Population { workload, ranked, costs: counted, limitations, partial, evidence } =
        point.project(selected.entries(), preceding, |identity| counters.entry_id(identity), rank)?;
    let query_evidence = selected.bind(evidence)?;
    let mut native = crate::WorkloadNative::default();
    for (position, own) in counted.into_iter().enumerate().filter_map(|(at, own)| Some((at, own?))) {
        native.queries.entry(position).or_default().costs = Some(costs(own));
    }
    let workload = native.join(workload)?;
    Ok(Some(RetainedStatements { workload, ranked, limitations, partial, query_evidence }))
}
