//! Bind the driver's settled native replies to the host's provider interface.
use std::sync::Arc;

use culprit_clickhouse_provider::{ClickHouseProvider, EstimatedPlan, component_version};
use culprit_core::{
    AnyNativePlan, ClickHousePlanFacts, ConnectionSpec, DatabaseIdentity, ExplainMode, LiveState, Plan, Provider,
    ProviderReadContext, QueryStat, ResolvedEngine, Result, ResultSet, ServerInfo, Session, SessionResourceUsage,
    SessionStatementContext, SnapshotAcquisition, SnapshotOptions, TelemetryProvider,
    changes::{PeriodData, QueryPeriods},
    telemetry::SourceShutdown,
};
use culprit_model::{
    ComponentVersion, EngineId, EngineRefusal, NativeIdentity, Period, ResolveResult,
    plan::{ParsedPlan, PlanAdmission, PortablePlan},
};
use culprit_portable_roster::{ExtendedEventsBatch, PLAN_REGISTRATIONS};
use culprit_read::{StatementObserver, StatementSettlement};

pub(super) struct ClickHouseBinding(ClickHouseProvider);

impl ClickHouseBinding {
    pub(super) fn open(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        let owner = context.admitted_engine().unwrap_or_else(|| {
            culprit_portable_roster::builtin_roster()
                .require(&culprit_core::engine_ids::CLICKHOUSE)
                .expect("the built-in roster includes ClickHouse")
        });
        let observer =
            context.is_observed().then(|| -> Arc<dyn StatementObserver> { Arc::new(ReadObservation(context.clone())) });
        let driver = ClickHouseProvider::new(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

struct ReadObservation(ProviderReadContext);

impl StatementObserver for ReadObservation {
    fn statement_started(&self, owner: ResolvedEngine) -> StatementSettlement {
        let reader = self.0.reader(owner.id());
        reader.setup_not_applicable();
        reader.checkpoint(1, None);
        Box::new(move |shutdown| reader.finish(shutdown))
    }
}

#[async_trait::async_trait]
impl Provider for ClickHouseBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(&self.0)
    }

    fn engine(&self) -> ResolvedEngine {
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

    async fn live(&self) -> Result<LiveState> {
        let read = self.0.live().await?;
        let sessions = read
            .processes
            .into_iter()
            .map(|r| Session {
                id: r.id,
                user: Some(r.user),
                database: Some(r.database),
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

    async fn sampled_execution_plan(&self, target: &DatabaseIdentity, query: &QueryStat) -> Result<Option<Plan>> {
        let Some(resources) = query.costs.as_ref().and_then(|costs| costs.clickhouse.as_ref()) else {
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

struct PlanOwner(ResolvedEngine);

impl PlanAdmission for PlanOwner {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        if &self.0.id() == id { Ok(()) } else { Err(EngineRefusal::InvalidSource) }
    }
}

fn bind_plan(owner: ResolvedEngine, portable: PortablePlan, native: Option<ClickHousePlanFacts>) -> Result<Plan> {
    let admission = PlanOwner(owner);
    let scope: culprit_plans::PlanScope<'_, AnyNativePlan, ExtendedEventsBatch> =
        culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&admission) };
    culprit_plans::finish_in(
        Plan::from_parts(portable, native.map(|facts| AnyNativePlan::ClickHouse(Box::new(facts))))?,
        scope,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::engine_ids;

    #[test]
    fn statement_observer_preserves_settlement_and_abandonment() {
        use culprit_core::{
            ProviderReadKind, ProviderReadObservation, ProviderReaderDisposition, ProviderSetupAccounting,
        };

        let observation =
            ProviderReadObservation::begin("clickhouse-observer".into(), ProviderReadKind::Probe).unwrap();
        let observer = ReadObservation(observation.context());
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE]).unwrap();
        let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
        observer.statement_started(owner)(SourceShutdown::Quiescent);
        drop(observer.statement_started(owner));
        let result = observation.finish(Ok(()));
        let readers = &result.acquisition().unwrap().readers;
        assert_eq!(readers.len(), 2);
        for reader in readers {
            assert_eq!(reader.engine, engine_ids::CLICKHOUSE);
            assert_eq!(reader.queries, Some(1));
            assert_eq!(reader.setup_accounting, ProviderSetupAccounting::NotApplicable);
        }
        assert_eq!(readers[0].disposition, ProviderReaderDisposition::Quiescent);
        assert_eq!(readers[1].disposition, ProviderReaderDisposition::Abandoned);
    }

    #[test]
    fn native_plan_binding_requires_the_driver_owner() {
        let samples: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/plan-samples.json")).unwrap();
        let sample = samples
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|group| group["plans"].as_array().unwrap())
            .find(|plan| plan["engine"] == "clickhouse")
            .unwrap();
        let measured: Plan = serde_json::from_value(sample.clone()).unwrap();
        let (portable, native) = measured.into_parts();
        let native = native.map(|facts| match facts {
            AnyNativePlan::ClickHouse(facts) => *facts,
            _ => panic!("expected the ClickHouse plan companion"),
        });
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE, engine_ids::SQLITE]).unwrap();
        let foreign = roster.require(&engine_ids::SQLITE).unwrap();
        assert!(bind_plan(foreign, portable.clone(), native.clone()).is_err());
        let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
        let bound = bind_plan(owner, portable, native).unwrap();
        assert_eq!(bound.engine_id(), &engine_ids::CLICKHOUSE);
        assert!(bound.insights.is_some());
        assert!(bound.view.is_some());
    }
}
