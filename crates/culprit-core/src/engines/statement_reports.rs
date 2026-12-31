//! The report of the statements that a server counts, from one saved read of its counters.

#[cfg(engine_owns = "counted")]
use crate::NativeQueryCosts;
use crate::evidence::NativeProjection;
#[cfg(engine_owns = "counted")]
use crate::evidence::NativeRange;
use culprit_check_kit::statement_report::KeptPlans;
#[cfg(engine_owns = "counted")]
use culprit_check_kit::statement_report::{CountedServer, CounterPoint, Population};
#[cfg(engine_owns = "counted")]
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_model::EngineId;
use culprit_model::workload::{
    family::RecordedInterval,
    share::{RankedStatements, RecognizedStatements, StatementsWithoutText},
};
#[cfg(engine_owns = "counted")]
use std::marker::PhantomData;

/// The counters of one saved read.
pub(crate) type SavedCounters<'a> =
    culprit_evidence::original_projection::statements::CounterRoster<'a, crate::telemetry::TelemetryRecord>;

/// Finds the statements behind the work of one interval.
pub(crate) type RankStatements<'a> = &'a dyn Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>;

/// The workload, its coverage and the original measurements form one projection.
pub(crate) struct RetainedStatements {
    pub workload: Option<crate::Workload>,
    /// The ranking of an interval that has no workload, such as one in which nothing ran.
    pub ranked: Option<RankedStatements>,
    /// What only the page of the hour says.
    pub without_text: Option<StatementsWithoutText>,
    pub limitations: Vec<culprit_model::derived_diagnosis::CollectedAnalysisLimitation>,
    /// Why some of the work isn't in it.
    pub gap: Option<culprit_model::LocalizedText>,
    pub query_evidence: culprit_evidence::original_projection::finding::StatementEvidence,
}

pub(crate) trait StatementReport: Send + Sync {
    /// Whether its servers can hold a copy of the database that nobody may write to.
    fn has_role(&self) -> bool;

    /// The plans that its servers keep beside the counters, if the report can say which statement used them.
    fn kept_plans(&self) -> Option<KeptPlans>;

    /// Project guarded retained statement-counter points joined with same-owner SQL definitions.
    fn project_retained<'a>(
        &self,
        counters: &'a SavedCounters<'a>,
        originals: &[&'a NativeProjection<'a>],
        rank: RankStatements<'_>,
    ) -> culprit_model::Result<Option<RetainedStatements>>;
}

#[cfg(engine_owns = "counted")]
struct CountedReport<Server>(PhantomData<fn() -> Server>);

/// The report for the engines whose server counts its statements.
pub(crate) fn statement_report(engine: &EngineId) -> Option<&'static dyn StatementReport> {
    let reports: [(EngineId, &'static dyn StatementReport); _] =
        culprit_knowledge_roster::each_engine!(counted, report_of);
    reports.into_iter().find(|(owner, _)| owner == engine).map(|(_, report)| report)
}

#[cfg(engine_owns = "counted")]
fn report_of<Server>() -> (EngineId, &'static dyn StatementReport)
where
    Server: CountedServer<Costs: Into<NativeQueryCosts>> + 'static,
{
    (Server::ENGINE, &CountedReport::<Server>(PhantomData))
}

#[cfg(engine_owns = "counted")]
impl<Server> StatementReport for CountedReport<Server>
where
    Server: CountedServer<Costs: Into<NativeQueryCosts>>,
{
    fn has_role(&self) -> bool {
        Server::HAS_ROLE
    }

    fn kept_plans(&self) -> Option<KeptPlans> {
        Server::KEPT_PLANS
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
        let Population { workload, ranked, without_text, costs, limitations, partial, removed, evidence } =
            point.project(selected.entries(), preceding, |identity| counters.entry_id(identity), rank)?;
        let query_evidence = selected.bind(evidence)?;
        let mut native = crate::WorkloadNative::default();
        for (position, own) in costs.into_iter().enumerate() {
            if own.is_some() {
                native.queries.entry(position).or_default().costs = own.map(Into::into);
            }
        }
        let gap = RetainedCoverage::gap(partial, removed);
        let workload = native.join(workload)?;
        Ok(Some(RetainedStatements { workload, ranked, without_text, limitations, gap, query_evidence }))
    }
}
