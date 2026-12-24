//! Bind the driver's settled native replies to the host's provider interface.
mod capture;
pub(super) mod recipes;
use std::sync::Arc;

use crate::{Provider, ProviderReadContext, ProviderReads, TelemetryProvider};
use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_clickhouse_provider::{ClickHouseProvider, EstimatedPlan, component_version};
use culprit_core::{LiveState, QueryStat, SnapshotAcquisition};
use culprit_model::{
    ComponentVersion, EngineId, EngineRefusal, NativeIdentity, Period, ResolveResult,
    plan::{ParsedPlan, PlanAdmission, PortablePlan},
};
use culprit_model::{
    Engine, ServerInfo,
    changes::{PeriodData, QueryPeriods},
    error::Result,
    identity::DatabaseIdentity,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan as Plan};
use culprit_portable_roster::{ExtendedEventsBatch, PLAN_REGISTRATIONS};
use culprit_protocol::{
    Session, SessionResourceUsage, SessionStatementContext, SourceShutdown, connection::ConnectionSpec,
};
use culprit_read::{StatementObserver, StatementSettlement};

pub(super) struct ClickHouseBinding(ClickHouseProvider);

impl ClickHouseBinding {
    pub(super) fn open(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        let owner = super::driver_owner(spec, &context, culprit_portable_roster::engine_ids::CLICKHOUSE)?;
        let observer =
            context.is_observed().then(|| -> Arc<dyn StatementObserver> { Arc::new(ReadObservation(context.clone())) });
        let driver = ClickHouseProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

struct ReadObservation(ProviderReadContext);

impl StatementObserver for ReadObservation {
    fn statement_started(&self, owner: Engine) -> StatementSettlement {
        let reader = self.0.reader(owner.id());
        reader.setup_not_applicable();
        reader.checkpoint(1, None);
        Box::new(move |shutdown| reader.finish(shutdown))
    }
}

#[async_trait::async_trait]
impl ProviderReads for ClickHouseBinding {
    fn engine(&self) -> Engine {
        self.0.engine()
    }
    fn collector_version(&self) -> ComponentVersion {
        component_version()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        self.0.source_shutdown()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        self.0.acquire(connection, options).await.map(SnapshotAcquisition::from_clickhouse)
    }
    async fn period_stats(
        &self,
        baseline: &Period,
        recent: &Period,
        population: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        let comparison = self.0.period_stats(baseline, recent, population).await?;
        Ok(Some(PeriodData {
            source: comparison.source,
            baseline: baseline.clone(),
            recent: recent.clone(),
            baseline_total: comparison.baseline_total,
            recent_total: comparison.recent_total,
            baseline_coverage: comparison.baseline_share,
            queries: comparison
                .queries
                .into_iter()
                .map(|query| QueryPeriods {
                    query_id: query.family,
                    text: query.text,
                    baseline: query.baseline,
                    recent: query.recent,
                    untracked: Some(comparison.limitation.clone()),
                    ..Default::default()
                })
                .collect(),
            notes: vec![comparison.limitation],
            ..Default::default()
        }))
    }
    async fn sampled_execution_plan(&self, target: &DatabaseIdentity, query: &QueryStat) -> Result<Option<Plan>> {
        let Some(resources) = query.costs.as_ref().and_then(|costs| costs.clickhouse()) else {
            return Ok(None);
        };
        let acquired = self.0.sampled_execution_plan_with_resources(target, &query.id, resources).await?;
        acquired
            .map(|wire| {
                let (portable, native) = wire.into_parts();
                bind_plan(self.engine(), portable, native)
            })
            .transpose()
    }
}

#[async_trait::async_trait]
impl Provider for ClickHouseBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
    async fn live(&self) -> Result<LiveState> {
        let read = self.0.live().await?;
        let sessions = read
            .processes
            .into_iter()
            .map(|r| Session {
                id: r.id,
                user: Some(r.user.into()),
                database: Some(r.database),
                maintenance: culprit_model::StatementMaintenance::classify_for_grammar(
                    &r.sql,
                    self.0.engine().grammar(),
                )
                .maintenance_kind(),
                sql: Some(r.sql),
                sql_context: Some(SessionStatementContext::CurrentRequest),
                elapsed_ms: Some(r.elapsed_ms),
                reads: Some(r.rows_read),
                state: "running".into(),
                resource_usage: Some(SessionResourceUsage {
                    memory_bytes: r.memory_bytes,
                    read_bytes: r.read_bytes,
                    written_bytes: r.written_bytes,
                }),
                progress_eligible: Some(false),
                activity_key: None,
                action_target: None,
                application: None,
                host: None,
                command: None,
                wait: None,
                wait_ms: None,
                wait_resources: None,
                blocked_by: None,
                transaction_ms: None,
                cpu_ms: r.cpu_ms,
                waiting_on_lock: None,
            })
            .collect();
        Ok(LiveState {
            finished: culprit_core::model::FinishedRead::notes_beside_blocking(),
            taken_at: read.taken_at,
            sessions,
            notes: read.notes,
            activity_census: None,
            session_census: None,
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
            session_action_route: None,
            blocking: None,
        })
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let EstimatedPlan { parsed: ParsedPlan { plan, native }, statement } = self.0.explain(sql, mode).await?;
        let mut plan = bind_plan(self.engine(), plan, native)?;
        plan.edit_portable(|plan| {
            plan.statement = Some(statement);
            Ok(())
        })?;
        Ok(plan)
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.run(sql, limit).await
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.preview(sql, limit).await
    }
}

struct PlanOwner(Engine);

impl PlanAdmission for PlanOwner {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        if &self.0.id() == id { Ok(()) } else { Err(EngineRefusal::InvalidSource) }
    }
}

fn bind_plan(owner: Engine, portable: PortablePlan, native: Option<ClickHousePlanFacts>) -> Result<Plan> {
    let admission = PlanOwner(owner);
    let scope: culprit_plans::PlanScope<'_, AnyNativePlan, ExtendedEventsBatch> =
        culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&admission) };
    culprit_plans::finish_in(
        Plan::from_parts(portable, native.map(|facts| AnyNativePlan::ClickHouse(Box::new(facts))))?,
        scope,
    )
}

#[cfg(test)]
mod tests;
