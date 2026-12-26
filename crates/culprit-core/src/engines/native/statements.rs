//! Keep statement counter identities, workload projection and internal retries under the same owner.
use crate::evidence::{NativeProjection, NativeRange};
use culprit_check_kit::statement_report::{CountedServer, CounterPoint, Population};
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_model::workload::{
    family::RecordedInterval,
    share::{RankedStatements, RecognizedStatements},
};
use std::convert::Infallible;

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
    /// Why some of the work isn't in it.
    pub gap: Option<culprit_model::LocalizedText>,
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

    /// The report of the statements that it counts. `None` for an engine that counts none.
    fn report(&self) -> Option<&dyn StatementReport> {
        None
    }
}

impl NativeStatementCounters for super::Portable {}

pub trait StatementReport: Send + Sync {
    /// Whether its servers can hold a copy of the database that nobody may write to.
    fn has_role(&self) -> bool;

    /// Project guarded retained statement-counter points joined with same-owner SQL definitions.
    fn project_retained<'a>(
        &self,
        counters: &'a SavedCounters<'a>,
        originals: &[&'a NativeProjection<'a>],
        rank: RankStatements<'_>,
    ) -> culprit_model::Result<Option<RetainedStatements>>;
}

/// The report of one read of the counters of such a server.
pub struct CountedReport<Server: CountedServer> {
    /// Puts the work that only this engine counts into the native union.
    pub costs: fn(Server::Costs) -> crate::NativeQueryCosts,
}

impl<Server: CountedServer<Costs = Infallible>> CountedReport<Server> {
    /// For a server that counts nothing of its own.
    pub const PORTABLE: Self = Self { costs: |none| match none {} };
}

impl<Server: CountedServer> StatementReport for CountedReport<Server> {
    fn has_role(&self) -> bool {
        Server::HAS_ROLE
    }

    fn project_retained<'a>(
        &self,
        counters: &'a SavedCounters<'a>,
        originals: &[&'a NativeProjection<'a>],
        rank: RankStatements<'_>,
    ) -> culprit_model::Result<Option<RetainedStatements>> {
        let Some(point) = counters.capture().and_then(CounterPoint::<Server>::guarded) else { return Ok(None) };
        let Some(selected) = counters.definitions::<NativeRange>(originals)? else { return Ok(None) };
        let preceding = selected.preceding().and_then(|roster| roster.capture()).and_then(CounterPoint::guarded);
        let Population { workload, ranked, costs, limitations, partial, removed, evidence } =
            point.project(selected.entries(), preceding, |identity| counters.entry_id(identity), rank)?;
        let query_evidence = selected.bind(evidence)?;
        let mut native = crate::WorkloadNative::default();
        for (position, own) in costs.into_iter().enumerate().filter_map(|(at, own)| Some((at, own?))) {
            native.queries.entry(position).or_default().costs = Some((self.costs)(own));
        }
        let gap = RetainedCoverage::gap(partial, removed);
        let workload = native.join(workload)?;
        Ok(Some(RetainedStatements { workload, ranked, limitations, gap, query_evidence }))
    }
}
