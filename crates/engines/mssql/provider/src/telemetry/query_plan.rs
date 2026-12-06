//! A bounded database observation on one reader, with the original physical identity confirmed at finish.
mod tuning;
use super::{
    native_clock,
    subject::{DatabaseAuthority, Identity},
};
use crate::{
    SourceReadMetrics, cache_summary,
    conn::Pool,
    query_store::tuning::{Kind, Layout, read_kind},
    read::{NativeRead, ReadSession, invalid_data, source_failure, stops_remaining_reads},
};
use culprit_model::{Result, StateSourceCoverage, time::ObservationWindow};
use culprit_mssql_knowledge::{
    database_identity::GovernanceProjection,
    plan_cache::summary::COUNTERS,
    query_store::snapshot::{QueryPlanFrame, QueryPlanPoint, QueryPlanRows},
    read_sources::query_store::PLAN_CACHE_USE,
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub(super) use tuning::bounded_budget as tuning_budget;

pub type QueryPlanCapture = Box<dyn NativeFrozenCapture<Frame = QueryPlanFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    point: QueryPlanPoint,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<QueryPlanCapture> {
    let budget = match point {
        QueryPlanPoint::Tuning => tuning_budget(budget),
        QueryPlanPoint::CacheSummary => budget.clone(),
    };
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(from_reader(io, point, budget.max_snapshot_rows, host, port))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: QueryPlanPoint,
    max_rows: u32,
    host: String,
    port: u16,
) -> QueryPlanCapture {
    Box::new(QueryPlanReader { io, point, max_rows: max_rows as usize, host, port, observed: None })
}
struct QueryPlanReader<R> {
    io: R,
    point: QueryPlanPoint,
    max_rows: usize,
    host: String,
    port: u16,
    observed: Option<(Identity, String)>,
}
impl<R: NativeRead> QueryPlanReader<R> {
    async fn admit(&mut self, owner: &Identity, used: usize) -> Result<usize> {
        let remaining = self.max_rows.saturating_sub(used);
        if remaining == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        owner.admit(&mut self.io).await?;
        Ok(remaining)
    }
    async fn tuning(&mut self, owner: &Identity) -> Result<(Vec<StateSourceCoverage>, QueryPlanRows)> {
        self.admit(owner, 0).await?;
        let layout = Layout::read(&mut self.io).await;
        if let Err(error) = &layout
            && stops_remaining_reads(error)
        {
            return Err(error.clone());
        }
        let mut sources = Vec::new();
        let mut rows = Vec::new();
        for kind in Kind::ALL {
            sources.push(self.tuning_source(owner, &layout, kind, &mut rows).await?);
        }
        Ok((sources, QueryPlanRows::Tuning(rows)))
    }

    async fn tuning_source(
        &mut self,
        owner: &Identity,
        layout: &Result<Layout>,
        kind: Kind,
        rows: &mut Vec<culprit_mssql_knowledge::workload_advice::capture::TuningRow>,
    ) -> Result<StateSourceCoverage> {
        let source = kind.source().name.to_owned();
        let layout = match layout {
            Ok(layout) => layout,
            Err(error) => return source_failure(source, error.clone()),
        };
        match layout.available(kind) {
            Ok(false) => return Ok(StateSourceCoverage::not_applicable(source)),
            Err(error) => return source_failure(source, error),
            Ok(true) => {}
        }
        let remaining = self.admit(owner, rows.len()).await?;
        match read_kind(&mut self.io, kind, layout, remaining).await {
            Ok(Some(batch)) => {
                if batch.len() > remaining {
                    return Err(CollectionStop::RowLimit.error());
                }
                let complete = kind.has_complete_attribution(&layout.plan_scope(), &batch);
                let coverage = StateSourceCoverage::observed(source, batch.len() as u32, complete);
                rows.extend(batch);
                Ok(coverage)
            }
            Ok(None) => Ok(StateSourceCoverage::not_applicable(source)),
            Err(error) => source_failure(source, error),
        }
    }

    async fn summary(&mut self, owner: &Identity) -> Result<(Vec<StateSourceCoverage>, QueryPlanRows)> {
        let remaining = self.admit(owner, 0).await?;
        let result = if remaining < COUNTERS {
            Err(CollectionStop::RowLimit.error())
        } else {
            cache_summary::read(&mut self.io).await
        };
        let source = PLAN_CACHE_USE.id.to_owned();
        let (coverage, summary) = match result {
            Ok(summary) => (StateSourceCoverage::collected(source, COUNTERS as u32), Some(summary)),
            Err(error) => (source_failure(source, error)?, None),
        };
        Ok((vec![coverage], QueryPlanRows::CacheSummary(summary)))
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for QueryPlanReader<R> {
    type Frame = QueryPlanFrame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<QueryPlanFrame> {
        let authority = match self.point {
            QueryPlanPoint::Tuning => DatabaseAuthority::LocalDatabase,
            QueryPlanPoint::CacheSummary => DatabaseAuthority::AzureOnly,
        };
        let owner = authority.read(&mut self.io, &self.host, self.port, GovernanceProjection::Identity).await?.identity;
        let (observed_from, _) = native_clock::clock(&mut self.io).await?;
        let (sources, rows) = match self.point {
            QueryPlanPoint::Tuning => self.tuning(&owner).await?,
            QueryPlanPoint::CacheSummary => self.summary(&owner).await?,
        };
        let (observed_until, _) = native_clock::clock(&mut self.io).await?;
        if !owner.accepts_observation_bounds(&observed_from, &observed_until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let frame = QueryPlanFrame {
            target: owner.target(),
            partition: owner.partition()?,
            window: ObservationWindow { observed_from, observed_until: observed_until.clone() },
            sources,
            rows,
        };
        self.observed = Some((owner, observed_until));
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let (owner, until) = self.observed.as_ref().ok_or_else(invalid_data)?;
        let after = owner.recheck(&mut self.io, &self.host, self.port).await?;
        Ok(owner.confirmed_by(&after, until))
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(in crate::telemetry) use tests::fixture;
