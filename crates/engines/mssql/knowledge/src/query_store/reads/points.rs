//! A bounded database observation on one reader, with the original physical identity confirmed at finish.
use crate::{
    plan_cache::{reads::summary as cache_summary, summary::COUNTERS},
    query_store::{
        reads::tuning::{Kind, Layout, read_kind},
        snapshot::{QueryPlanFrame, QueryPlanPoint, QueryPlanRows},
    },
    read_sources::query_store::PLAN_CACHE_USE,
    session::stops_remaining_reads,
};
use crate::{
    rights,
    session::{FrozenRequest, Opening, SqlServerSession, source_failure},
    subject::{
        DatabaseAuthority, Identity,
        observation::{DatabaseObservation, DatabasePoint, ObservedDatabase, PointCapture},
    },
};
use culprit_model::{
    Result, SourceFailure, StateSourceCoverage, catalog_key,
    coverage::{SourcePart, WhyPartial},
};
use culprit_protocol::CollectionStop;
pub struct QueryPlanRead {
    point: QueryPlanPoint,
    max_rows: usize,
}

impl FrozenRequest for QueryPlanPoint {
    type Capture = PointCapture<QueryPlanRead>;
    fn capture(self, Opening { subject, budget, host, port, .. }: Opening) -> Result<Self::Capture> {
        let read = QueryPlanRead { point: self, max_rows: budget.max_snapshot_rows as usize };
        Ok(PointCapture::new(read, subject, host, port))
    }
}

impl QueryPlanRead {
    async fn admit(&self, io: &mut impl SqlServerSession, owner: &Identity, used: usize) -> Result<usize> {
        let remaining = self.max_rows.saturating_sub(used);
        if remaining == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        owner.admit(io).await?;
        Ok(remaining)
    }
    async fn tuning(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
    ) -> Result<(Vec<StateSourceCoverage>, QueryPlanRows)> {
        self.admit(io, owner, 0).await?;
        let layout = Layout::read(io).await;
        if let Err(error) = &layout
            && stops_remaining_reads(error)
        {
            return Err(error.clone());
        }
        let mut sources = Vec::new();
        let mut rows = Vec::new();
        for kind in Kind::ALL {
            sources.push(self.tuning_source(io, owner, &layout, kind, &mut rows).await?);
        }
        Ok((sources, QueryPlanRows::Tuning(rows)))
    }

    async fn tuning_source(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
        layout: &Result<Layout>,
        kind: Kind,
        rows: &mut Vec<crate::workload_advice::capture::TuningRow>,
    ) -> Result<StateSourceCoverage> {
        let source = kind.source().name.to_owned();
        let layout = match layout {
            Ok(layout) => layout,
            Err(error) => return source_failure(source, error.clone(), rights::OPEN.named),
        };
        if !layout.available(kind) {
            return Ok(StateSourceCoverage::not_applicable(source));
        }
        let remaining = self.admit(io, owner, rows.len()).await?;
        match read_kind(io, kind, layout, remaining).await {
            Ok(Some(batch)) => {
                if batch.rows.len() > remaining {
                    return Err(CollectionStop::RowLimit.error());
                }
                let part = (!kind.has_complete_attribution(&batch.rows))
                    .then_some(SourcePart::Because(WhyPartial::UnknownCopies));
                let coverage = StateSourceCoverage::observed(source, batch.rows.len() as u32, true)
                    .with_unread_counts(batch.unread_counts)
                    .with_part(part)
                    .with_failure(batch.unread_replicas.map(|error| SourceFailure::of(&error, rights::STATE.named)));
                rows.extend(batch.rows);
                Ok(coverage)
            }
            Ok(None) => Ok(StateSourceCoverage::not_applicable(source)),
            Err(error) => source_failure(source, error, rights::STATE.named),
        }
    }

    async fn summary(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
    ) -> Result<(Vec<StateSourceCoverage>, QueryPlanRows)> {
        let remaining = self.admit(io, owner, 0).await?;
        let result =
            if remaining < COUNTERS { Err(CollectionStop::RowLimit.error()) } else { cache_summary::read(io).await };
        let source = PLAN_CACHE_USE.id.to_owned();
        let (coverage, summary) = match result {
            Ok(summary) => (StateSourceCoverage::collected(source, COUNTERS as u32), Some(summary)),
            Err(error) => (source_failure(source, error, rights::AZURE_SERVER_STATE.named)?, None),
        };
        Ok((vec![coverage], QueryPlanRows::CacheSummary(summary)))
    }
}

#[async_trait::async_trait]
impl DatabasePoint for QueryPlanRead {
    type Frame = QueryPlanFrame;
    type Rows = (Vec<StateSourceCoverage>, QueryPlanRows);
    fn authority(&self) -> DatabaseAuthority {
        match self.point {
            QueryPlanPoint::Tuning => DatabaseAuthority::LocalDatabase,
            QueryPlanPoint::CacheSummary => {
                DatabaseAuthority::AzureOnly(catalog_key!("provider.mssql.not_offered.plan_cache"))
            }
        }
    }
    async fn read<S: SqlServerSession>(&self, io: &mut S, started: &DatabaseObservation) -> Result<Self::Rows> {
        match self.point {
            QueryPlanPoint::Tuning => self.tuning(io, &started.owner).await,
            QueryPlanPoint::CacheSummary => self.summary(io, &started.owner).await,
        }
    }
    fn frame(&self, observed: &ObservedDatabase, (sources, rows): Self::Rows) -> Result<Self::Frame> {
        let hidden = observed.owner.unplaced();
        Ok(QueryPlanFrame {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            window: observed.window.clone(),
            sources: sources.into_iter().map(|source| source.of_unknown_run(hidden.as_ref())).collect(),
            rows,
        })
    }
}
