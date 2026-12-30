//! Bind the SQL Server driver's settled results at native provider registration.
#[cfg(all(test, debug_assertions))]
mod activity_live_routes;
#[cfg(all(test, debug_assertions))]
mod activity_routes;
#[cfg(all(test, debug_assertions))]
mod assertions;
mod builtin_safety;
mod captures;
mod declared;
#[cfg(test)]
mod hidden_start;
#[cfg(test)]
mod history_after_a_restart;
#[cfg(test)]
mod outbox_capture;
#[cfg(all(test, debug_assertions))]
mod performance_routes;
#[cfg(test)]
mod profile_tests;
#[cfg(all(test, debug_assertions))]
mod question_room;
#[cfg(test)]
mod recipe_contract_tests;
mod recipes;
#[cfg(test)]
mod saved;
#[cfg(all(test, debug_assertions))]
mod scan;
#[cfg(all(test, debug_assertions))]
mod scripted;
mod snapshot;
#[cfg(all(test, debug_assertions))]
mod telemetry_routes;
use crate::{
    BuiltinSafety, CostQualification, ProviderDeclaration, ScanSource, ServerStatement, SourceProfileAdmission,
    TelemetryProvider, TelemetryRequest,
};
use culprit_core::facts::EngineFact;
use culprit_core::{
    ChangeEvent, ListedLocks, LiveState, PopulationAcquisition, QueryProgress, SnapshotAcquisition, WaitSample,
    telemetry::{CollectionRequest, RetainedActualPlan, TelemetrySource},
};
use culprit_model::{DatabaseIdentity, NativeIdentity};
use culprit_model::{
    Engine, SessionAction,
    changes::{Period, PeriodData},
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::Result,
    interactive::ResultSet,
    snapshot_options::SnapshotOptions,
};
use culprit_mssql_host::native::{MssqlProvider, component_version};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::{RetainedActualPlanRequest, SessionActionOutcome, SessionActionTarget};
use std::sync::Arc;

/// Host instantiation of the SQL Server fact catalogue.
type MssqlFact = culprit_mssql::facts::MssqlFact<
    culprit_core::telemetry::ActivityObservation,
    culprit_core::telemetry::CollectionDescription,
    culprit_core::Observation,
>;

/// Attach an owner-finished SQL Server plan to the native plan union.
fn bind_plan(plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>) -> Result<Plan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    culprit_portable_roster::lift_plan(plan)
}

/// Bind a Query Store runtime or wait fragment to its host telemetry record variant.
fn bind_fragment(
    fragment: culprit_mssql::query_store::fragment::QueryStoreFragment,
) -> culprit_core::telemetry::TelemetryRecord {
    use culprit_mssql::query_store::fragment::QueryStoreFragment;
    match fragment {
        QueryStoreFragment::QueryRuntime(row) => culprit_core::telemetry::TelemetryRecord::QueryRuntime(row),
        QueryStoreFragment::QueryWaits(row) => culprit_core::telemetry::TelemetryRecord::QueryWaits(row),
    }
}

mod telemetry;

mod selections;

#[cfg(test)]
mod plan_capture;

#[cfg(test)]
mod page_waits;

#[cfg(test)]
mod ext;

#[cfg(test)]
use culprit_mssql::host_ext::MssqlInvestigationSourceExt;
#[cfg(test)]
use ext::{MssqlObservationBodyExt, MssqlSnapshotDraftExt};

use culprit_mssql_host::MssqlHost;

pub fn declaration() -> ProviderDeclaration {
    MssqlBinding::declaration(
        recipes::declarations(),
        recipes::profile_selectors(),
        Some(BuiltinSafety { component: component_version(), verifier: Arc::new(builtin_safety::verify) }),
        Some(CostQualification {
            open: |spec, owner, request| {
                MssqlBinding::bind(MssqlProvider::new_in(spec, owner, None)?).qualification_source(request)
            },
            assess: crate::mssql::captures::assess_recipe_qualification,
        }),
    )
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    /// Bind a driver that a test has built, such as one with a scripted server.
    pub fn bind(driver: super::MssqlProvider) -> Box<dyn crate::Provider> {
        Box::new(super::MssqlBinding::bind(driver))
    }
}

fn activity_approval(
    request: &CollectionRequest,
    admission: Option<&SourceProfileAdmission>,
) -> Result<Option<culprit_mssql_host::native::ActivityApproval>> {
    admission
        .map(|admission| {
            let guard = admission.open_guard(request)?;
            crate::mssql::captures::activity_read_approval(guard, admission.builtin_policy(), builtin_safety::verify)
        })
        .transpose()
}

impl crate::adapter::Projection for MssqlHost {
    const SCAN_BUDGET: Self::ScanBudget = ();

    fn snapshot(input: Self::Acquisition, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(input, options)
    }

    fn plan(_: Engine, input: Self::Plan) -> Result<Plan> {
        bind_plan(input)
    }

    fn sessions(_: Engine, input: Self::Live) -> Result<LiveState> {
        crate::mssql::captures::bind_live(input)
    }
}

type MssqlBinding = crate::adapter::Adapter<MssqlHost>;

#[async_trait::async_trait]
impl crate::ProviderReads for MssqlBinding {
    async fn acquire_populations(&self, connection: &str, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
        let input = self.0.read_populations(connection, options).await?;
        snapshot::bind_populations(input, options)
    }
    async fn lock_waits(&self) -> Result<ListedLocks> {
        self.0.lock_waits().await.map(|locks| locks.map_native(|never| match never {}))
    }
    async fn deadlocks_in(&self, since_hours: f64, _engine: EngineAccess) -> Result<DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }
    async fn recorded_changes_in(&self, since: &str, _engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        self.0
            .recorded_changes(since)
            .await
            .map(|changes| changes.into_iter().map(ChangeEvent::from_catalog_change).collect())
    }
    async fn wait_sample(&self, seconds: u32) -> Result<WaitSample> {
        self.0.wait_sample(seconds).await.map(|sample| sample.map_categories(Into::into))
    }
    async fn period_stats(
        &self,
        baseline: &Period,
        recent: &Period,
        population: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        self.0.period_stats(baseline, recent, population).await
    }
    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<QueryProgress> {
        self.0.query_progress(session, with_plan).await.and_then(crate::mssql::captures::bind_progress)
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }
    async fn last_actual_plan(&self, request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        let retained = self.0.last_actual_plan(request).await?;
        Ok(RetainedActualPlan { plan: bind_plan(retained.plan)?, provenance: retained.provenance.into() })
    }
}

#[async_trait::async_trait]
impl crate::Provider for MssqlBinding {
    fn as_telemetry(&self) -> Option<&dyn crate::TelemetryProvider> {
        Some(self)
    }
    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }

    async fn live_with_database(&self) -> Result<(LiveState, Option<DatabaseIdentity>)> {
        let (live, database) = self.0.live_with_database().await?;
        Ok((crate::mssql::captures::bind_live(live)?, database))
    }

    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.execute(sql, limit).await
    }
    async fn statement_types(&self, sql: &str) -> Result<Option<Vec<ServerStatement>>> {
        Ok(self
            .0
            .statement_types(sql)
            .await?
            .map(|labels| labels.into_iter().map(|label| ServerStatement::for_engine(self.engine(), label)).collect()))
    }
}

#[async_trait::async_trait]
impl TelemetryProvider for MssqlBinding {
    fn idle_sessions(&self) -> Vec<culprit_protocol::lost_read::RecordedSession> {
        self.0.idle_sessions()
    }
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_sessions(journal);
    }
    fn next_read_when_busy(&self, when_busy: culprit_protocol::recipes::WhenBusy) {
        self.0.next_read_when_busy(when_busy);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.0.lost_read(sessions).await
    }
    async fn telemetry_resources(
        &self,
        request: &culprit_protocol::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        let resource = self.0.discover_resource(request.kind, &request.budget).await?;
        crate::mssql::captures::bind_resource_discovery(request, resource, recipes::collections_for)
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        match input {
            TelemetryRequest::Ordinary(request) => {
                let (read, bounded) = recipes::ordinary(request)?;
                self.declared_source(read, &bounded, None)
            }
            TelemetryRequest::Profiled { request, profile } => {
                self.declared_source(recipes::profiled(request, profile)?, request, Some(profile))
            }
        }
    }
    async fn telemetry_definitions(
        &self,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::query_definitions::hydration::BodyBatch> {
        self.0.telemetry_definitions(request, profile).await
    }

    async fn telemetry_intervals(
        &self,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        profile: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.0.telemetry_intervals(request, profile).await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_captures;

#[cfg(test)]
mod refused_connection;
#[cfg(test)]
mod relational_inputs;
