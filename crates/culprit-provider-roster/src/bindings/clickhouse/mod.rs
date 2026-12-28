//! Bind the driver's settled native replies to the host's provider interface.
mod capture;
mod recipes;
mod snapshot;
#[cfg(test)]
mod tests;
use std::sync::Arc;

use crate::{BuiltinSafety, ProviderDeclaration, ScanSource};
use culprit_clickhouse_host::native::{EstimatedPlan, LiveProcessesRead, component_version};
use culprit_clickhouse_knowledge::evidence::ClickHouseQueryResources;
use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_core::{LiveState, QueryStat, SnapshotAcquisition};
use culprit_model::{
    Engine,
    changes::{PeriodData, QueryPeriods},
    error::Result,
    identity::DatabaseIdentity,
    snapshot_options::SnapshotOptions,
};
use culprit_model::{
    EngineId, EngineRefusal, NativeIdentity, Period, ResolveResult,
    plan::{ParsedPlan, PlanAdmission, PortablePlan},
};
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan as Plan};
use culprit_portable_roster::{ExtendedEventsBatch, PLAN_REGISTRATIONS};
use culprit_protocol::{Session, SessionResourceUsage, SessionStatementContext};

use culprit_clickhouse_host::ClickHouseHost;

pub fn declaration() -> ProviderDeclaration {
    ClickHouseBinding::declaration(
        recipes::telemetry_recipes(),
        recipes::telemetry_profile_selectors(),
        Some(BuiltinSafety { component: component_version(), verifier: Arc::new(recipes::verify_builtin_safety) }),
        None,
    )
}

impl crate::adapter::Projection for ClickHouseHost {
    const SCAN_BUDGET: Self::ScanBudget = ();

    fn snapshot(input: Self::Acquisition, _: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(input)
    }

    fn plan(owner: Engine, input: Self::Plan) -> Result<Plan> {
        let EstimatedPlan { parsed: ParsedPlan { plan, native }, statement } = input;
        let mut plan = bind_plan(owner, plan, native)?;
        plan.edit_portable(|plan| {
            plan.statement = Some(statement);
            Ok(())
        })?;
        Ok(plan)
    }

    fn sessions(owner: Engine, input: Self::Live) -> Result<LiveState> {
        Ok(live_state(input, owner.grammar()))
    }
}

type ClickHouseBinding = crate::adapter::Adapter<ClickHouseHost>;

#[async_trait::async_trait]
impl crate::ProviderReads for ClickHouseBinding {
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
        let Some(resources) = query.costs.as_ref().and_then(|costs| costs.own::<ClickHouseQueryResources>()) else {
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
impl crate::Provider for ClickHouseBinding {
    fn as_telemetry(&self) -> Option<&dyn crate::TelemetryProvider> {
        Some(self)
    }
}

fn live_state(read: LiveProcessesRead, grammar: &culprit_model::GrammarProfile) -> LiveState {
    let sessions = read
        .processes
        .into_iter()
        .map(|r| Session {
            id: r.id,
            user: Some(r.user.into()),
            database: Some(r.database),
            maintenance: culprit_model::StatementMaintenance::classify_for_grammar(&r.sql, grammar).maintenance_kind(),
            sql: Some(r.sql),
            sql_context: Some(SessionStatementContext::CurrentRequest),
            code: None,
            sql_unavailable: None,
            elapsed_ms: Some(r.elapsed_ms),
            reads: Some(r.rows_read),
            state: "running".into(),
            resource_usage: Some(SessionResourceUsage {
                memory_bytes: r.memory_bytes,
                read_bytes: r.read_bytes,
                written_bytes: r.written_bytes,
            }),
            progress_eligible: Some(false),
            blocking_status: None,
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
    LiveState {
        // This read asks nothing about locks, and its note on that has to count.
        finished: culprit_core::model::FinishedRead::default(),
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
