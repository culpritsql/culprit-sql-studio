//! Bind the SQL Server driver's settled results at native provider registration.
#[cfg(all(test, debug_assertions))]
mod activity_live_routes;
#[cfg(all(test, debug_assertions))]
mod activity_routes;
#[cfg(all(test, debug_assertions))]
mod assertions;
#[cfg(test)]
#[path = "../../../../../tests/support/capture_fixtures/baseline_profile.rs"]
mod baseline_profile;
mod builtin_safety;
mod declared;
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
use culprit_core::{
    ChangeEvent, LiveState, LockWait, PopulationAcquisition, QueryProgress, SnapshotAcquisition, WaitSample,
    facts::mssql::bind_plan,
    telemetry::{CollectionRequest, RetainedActualPlan, TelemetrySource},
};
use culprit_model::{ComponentVersion, DatabaseIdentity, NativeIdentity};
use culprit_model::{
    Engine, ServerInfo, SessionAction,
    changes::{Period, PeriodData},
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_mssql_provider::ReaderWork;
use culprit_mssql_provider::{MssqlProvider, component_version};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::{RetainedActualPlanRequest, SessionActionOutcome, SessionActionTarget};
use culprit_provider_contract::{
    BuiltinSafety, CostQualification, Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReadContext,
    ProviderReads, ServerStatement, SourceProfileAdmission, TelemetryProvider, TelemetryRequest,
};
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Arc;

pub fn declaration() -> ProviderDeclaration {
    ProviderDeclaration {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        reads: culprit_mssql_provider::capture_recipes::DECLARED_READS,
        construction: ProviderConstructionPolicy::DeferredNativeWork,
        open: |spec, owner, context| Ok(Box::new(MssqlBinding::open(spec, owner, context)?)),
        recipes: recipes::declarations(),
        builtin_safety: Some(BuiltinSafety {
            component: component_version(),
            verifier: Arc::new(builtin_safety::verify),
        }),
        profile_selectors: recipes::profile_selectors(),
        cost_qualification: Some(CostQualification {
            open: |spec, owner, request| {
                MssqlBinding(MssqlProvider::new_in(spec, owner, None)?).qualification_source(request)
            },
            assess: culprit_core::facts::mssql::assess_recipe_qualification,
        }),
    }
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    /// Bind a driver that a test has built, such as one with a scripted server.
    pub fn bind(driver: super::MssqlProvider) -> Box<dyn super::Provider> {
        Box::new(super::MssqlBinding(driver))
    }
}

struct MssqlBinding(MssqlProvider);

impl MssqlBinding {
    fn open(spec: &ConnectionSpec, owner: Engine, context: ProviderReadContext) -> Result<Self> {
        let observer = context
            .is_observed()
            .then(|| -> Arc<dyn ReaderObserver<ReaderWork>> { Arc::new(ReadObservation(context.clone())) });
        let driver = MssqlProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

fn activity_approval(
    request: &CollectionRequest,
    admission: Option<&SourceProfileAdmission>,
) -> Result<Option<culprit_mssql_provider::ActivityApproval>> {
    admission
        .map(|admission| {
            let guard = admission.open_guard(request)?;
            culprit_core::facts::mssql::activity_read_approval(
                guard,
                admission.builtin_policy(),
                builtin_safety::verify,
            )
        })
        .transpose()
}

struct ReadObservation(ProviderReadContext);

impl ReaderObserver<ReaderWork> for ReadObservation {
    fn reader_started(&self, owner: Engine) -> ReaderObservation<ReaderWork> {
        let reader = self.0.reader(owner.id());
        let observer = reader.observer();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, work| {
                let (source, setup) = work.map(|work: ReaderWork| (work.source, work.setup)).unwrap_or_default();
                observer.checkpoint(queries, source.map(Into::into));
                if let Some((queries, metrics)) = setup {
                    observer.setup_checkpoint(queries, metrics.map(Into::into));
                }
            }),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::UnhookedEnrichment);
    }
}

#[async_trait::async_trait]
impl ProviderReads for MssqlBinding {
    fn collector_version(&self) -> ComponentVersion {
        component_version()
    }
    fn engine(&self) -> Engine {
        self.0.engine()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        self.0.source_shutdown()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        let input = self.0.read_snapshot(connection, options).await?;
        snapshot::bind(input, options)
    }
    async fn acquire_populations(&self, connection: &str, options: &SnapshotOptions) -> Result<PopulationAcquisition> {
        let input = self.0.read_populations(connection, options).await?;
        snapshot::bind_populations(input, options)
    }
    async fn lock_waits(&self) -> Result<Vec<LockWait>> {
        self.0
            .lock_waits()
            .await
            .map(|waits| waits.into_iter().map(|wait| wait.map_native(|never| match never {})).collect())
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
        self.0.query_progress(session, with_plan).await.and_then(culprit_core::facts::mssql::bind_progress)
    }
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }
    async fn last_actual_plan(&self, request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        let retained = self.0.last_actual_plan(request).await?;
        Ok(RetainedActualPlan { plan: bind_plan(retained.plan)?, provenance: retained.provenance })
    }
}

#[async_trait::async_trait]
impl Provider for MssqlBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        bind_plan(self.0.explain(sql, mode).await?)
    }
    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }
    async fn live(&self) -> Result<LiveState> {
        self.0.live().await.and_then(culprit_core::facts::mssql::bind_live)
    }
    async fn live_with_database(&self) -> Result<(LiveState, Option<DatabaseIdentity>)> {
        let (live, database) = self.0.live_with_database().await?;
        Ok((culprit_core::facts::mssql::bind_live(live)?, database))
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.run(sql, limit).await
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.preview(sql, limit).await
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
        culprit_core::facts::mssql::bind_resource_discovery(request, resource, recipes::collections_for)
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
mod tests {
    use culprit_protocol::SourceShutdown;

    use super::*;
    use culprit_protocol::provider_observation::{
        ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting,
    };
    use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};
    use culprit_provider_contract::ProviderReadObservation;

    #[test]
    fn catalog_change_binds_the_original_trigger_time_and_parent_table() {
        use culprit_mssql::catalog::{
            changes::{CatalogChange, CatalogChangeAction},
            objects::MssqlCatalogObject,
        };
        let change = CatalogChange {
            object: MssqlCatalogObject {
                identity: culprit_mssql_portable::plan::MssqlObjectIdentity {
                    database_id: 7,
                    object_id: 21,
                    created_without_offset: "2020-01-01T04:00:00.0000000".into(),
                },
                schema: "dbo".into(),
                name: "OrderAudit".into(),
                native_type: "TR".into(),
                modified_without_offset: "2020-02-02T18:00:00.0000000".into(),
                parent_object_id: Some(19),
                parent_schema: Some("sales".into()),
                parent_name: Some("Orders".into()),
            },
            action: CatalogChangeAction::Changed,
            at: "2020-02-02T15:00:00Z".into(),
        };
        let event = ChangeEvent::from_catalog_change(change.into_event());
        assert_eq!(event.id, "code:dbo.orderaudit:2020-02-02T15:00:00Z");
        assert_eq!(event.source, culprit_model::events::EventSource::Database);
        assert_eq!(event.action, Some(culprit_model::events::EventAction::Changed));
        assert_eq!(event.table, Some(culprit_model::events::EventTable::new("sales", "Orders")));
        assert_eq!(event.object.as_deref(), Some("OrderAudit"));
        assert_eq!(event.title.text(), "Trigger OrderAudit on sales.Orders was altered");
    }

    #[test]
    fn separate_setup_and_source_checkpoints_follow_the_original_reader_settlement() {
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        for (measured, disposition) in [
            (true, ProviderReaderDisposition::Quiescent),
            (false, ProviderReaderDisposition::Quiescent),
            (true, ProviderReaderDisposition::Abandoned),
        ] {
            let read =
                ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe)
                    .unwrap();
            let operation = read.operation().unwrap();
            let context = operation.context();
            context.complete_reader_coverage();
            let observer = ReadObservation(context).reader_started(engine);
            let metrics =
                measured.then(|| culprit_read::ReadMetricsRecorder::with_grammar(engine.grammar()).snapshot().unwrap());
            let source = metrics.clone().map(|client| {
                culprit_mssql::resources::session_read::qualification::SourceReadMetrics { client, session: None }
            });
            (observer.checkpoint)(0, Some(ReaderWork { source, setup: Some((0, metrics)) }));
            if disposition == ProviderReaderDisposition::Quiescent {
                (observer.settle)(SourceShutdown::Quiescent);
            } else {
                drop(observer);
            }
            let _ = operation.source_finished(
                &Ok::<(), culprit_model::Error>(()),
                ProviderReadDisposition::NotStarted,
                Ok(()),
            );
            let attempt = read.finish(Ok(()));
            let summary = attempt.acquisition().unwrap();
            assert!(summary.is_valid());
            let reader = &summary.readers[0];
            assert_eq!(reader.queries, Some(0));
            assert_eq!(reader.setup_queries, Some(0));
            assert_eq!(reader.setup_accounting, ProviderSetupAccounting::Separate);
            assert_eq!(reader.disposition, disposition);
            let expected = match (measured, disposition) {
                (false, _) => ProviderReadCoverage::Partial {
                    gaps: vec![ProviderReadGap::MissingReaderSnapshot, ProviderReadGap::MissingSetupSnapshot],
                },
                (_, ProviderReaderDisposition::Abandoned) => {
                    ProviderReadCoverage::Partial { gaps: vec![ProviderReadGap::ReaderAbandoned] }
                }
                _ => ProviderReadCoverage::Complete,
            };
            assert_eq!(summary.coverage, expected);
        }
    }
}

#[cfg(test)]
mod native_captures;

#[cfg(test)]
mod refused_connection;
#[cfg(test)]
mod relational_inputs;
