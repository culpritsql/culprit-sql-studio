//! Bind the MySQL driver's settled replies at the installed provider boundary.

use std::sync::Arc;

use culprit_core::{
    ChangeEvent, ConnectionSpec, DeadlockReport, EngineAccess, EventAction, EventKind, EventSource, ExplainMode,
    LiveState, LockWait, Plan, Provider, ProviderReadContext, ProviderReadGap, QueryProgress, RecordedStatement,
    ResolvedEngine, Result, ResultSet, ServerInfo, SessionAction, SessionActionOutcome, SessionActionTarget,
    SnapshotAcquisition, SnapshotOptions, TelemetryProvider, WaitSample, WaitStat,
    changes::{Period, PeriodData},
};
use culprit_model::{ComponentVersion, NativeIdentity};
use culprit_mysql_provider::{
    LiveLockWait, LiveReply, MysqlNativeSource, MysqlPlan, MysqlProvider, MysqlSource, compiled_read_signature,
    component_version, declared_reads,
};
use culprit_protocol::SourceShutdown;
use culprit_read::{ReaderObservation, ReaderObserver};

pub(super) struct MysqlBinding(pub(super) MysqlProvider);

pub(super) fn recipe_catalog() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    culprit_core::read_adapter::mysql_read_catalog(&declared_reads(), component_version(), &compiled_read_signature())
}

pub(super) fn verify_builtin_safety(policy: &culprit_core::telemetry::BuiltinRecipeSafety) -> Result<bool> {
    Ok(culprit_core::read_adapter::mysql_catalog_verifies(policy, &recipe_catalog()))
}

#[cfg(feature = "collector")]
pub(super) fn profile_selectors() -> Vec<culprit_core::telemetry::RecipeSelector> {
    culprit_core::read_adapter::mysql_profile_selectors(&declared_reads())
}

impl MysqlBinding {
    pub(super) fn new(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        let owner = context.admitted_engine().unwrap_or_else(|| {
            culprit_portable_roster::builtin_roster()
                .require(&culprit_core::engine_ids::MYSQL)
                .expect("the built-in roster includes MySQL")
        });
        let observer =
            context.is_observed().then(|| -> Arc<dyn ReaderObserver> { Arc::new(ReadObservation(context.clone())) });
        let driver = MysqlProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

struct ReadObservation(ProviderReadContext);

impl ReaderObserver for ReadObservation {
    fn reader_started(&self, owner: ResolvedEngine) -> ReaderObservation {
        let reader = self.0.reader(owner.id());
        reader.setup_included();
        let checkpoint = reader.observer();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, metrics| checkpoint.checkpoint(queries, metrics.map(Into::into))),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::UnhookedEnrichment);
    }
}

#[async_trait::async_trait]
impl Provider for MysqlBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }

    fn collector_version(&self) -> ComponentVersion {
        component_version()
    }

    fn engine(&self) -> ResolvedEngine {
        self.0.engine()
    }

    fn source_shutdown(&self) -> SourceShutdown {
        self.0.source_shutdown()
    }

    async fn probe(&self) -> Result<ServerInfo> {
        self.0.probe().await
    }

    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        self.0.acquire(connection, options).await.map(SnapshotAcquisition::from_mysql)
    }

    async fn explain_recorded(&self, statement: RecordedStatement<'_>) -> Result<Plan> {
        bind_plan(self.engine(), self.0.explain_recorded(statement.sql()).await?)
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        bind_plan(self.engine(), self.0.explain(sql, mode).await?)
    }

    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }

    async fn lock_waits(&self) -> Result<Vec<LockWait>> {
        self.0.lock_waits().await.map(|waits| waits.into_iter().map(bind_lock).collect())
    }

    async fn deadlocks_in(&self, since_hours: f64, _engine: EngineAccess) -> Result<DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }

    async fn recorded_changes_in(&self, since: &str, _engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        self.0.recorded_changes(since).await.map(|changes| changes.into_iter().map(bind_change).collect())
    }

    async fn wait_sample(&self, seconds: u32) -> Result<WaitSample> {
        self.0.wait_sample(seconds).await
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
        self.0.query_progress(session, with_plan).await.and_then(culprit_core::read_adapter::bind_mysql_progress)
    }

    async fn live(&self) -> Result<LiveState> {
        self.0.live().await.map(|reply| bind_live(self.engine(), reply))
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
}

#[async_trait::async_trait]
impl TelemetryProvider for MysqlBinding {
    fn telemetry_source_for_safety(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        use culprit_core::read_adapter::{SourceProfileGuard, mysql_profiled_read};
        use culprit_mysql_provider::MysqlNativeProfile;

        let (selected, policy) = mysql_profiled_read(profile, verify_builtin_safety)?;
        bind_source(self.0.open_profiled_source(request, selected, || {
            let guard = SourceProfileGuard::new(request, profile)?;
            Ok(MysqlNativeProfile::builtin(guard.native_guard(), move || verify_builtin_safety(&policy)))
        })?)
    }

    fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let (selection, request) =
            culprit_core::read_adapter::prepare_mysql_capture(request, &declared_reads(), || {
                self.0.check_capture_database()
            })?;
        bind_native_source(self.0.open_capture(selection, &request.budget)?, &request)
    }

    async fn telemetry_resources(
        &self,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        use culprit_core::read_adapter::{bind_mysql_instance, mysql_instance_discovery_budget};
        self.0
            .discover_instance(mysql_instance_discovery_budget(request)?, |instance| {
                bind_mysql_instance(request, instance)
            })
            .await
    }
}

fn bind_source(source: MysqlSource) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
    match source {
        MysqlSource::Frozen { request, reader } => bind_native_source(MysqlNativeSource::Frozen(reader), &request),
        MysqlSource::Paged { request, reader } => bind_native_source(MysqlNativeSource::Paged(reader), &request),
    }
}

fn bind_native_source(
    source: MysqlNativeSource,
    request: &culprit_core::telemetry::CollectionRequest,
) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
    use culprit_core::read_adapter::{
        BoundFrozenReader, BoundPagedReader, FrozenSource, MysqlPageBinding, SnapshotSource, bind_mysql_frozen,
    };
    match source {
        MysqlNativeSource::Frozen(reader) => {
            Ok(Box::new(FrozenSource::new(BoundFrozenReader::new(reader, bind_mysql_frozen, Into::into), request)?))
        }
        MysqlNativeSource::Paged(reader) => {
            Ok(Box::new(SnapshotSource::new(BoundPagedReader::new(reader, MysqlPageBinding), request)?))
        }
    }
}

fn bind_plan(owner: ResolvedEngine, plan: MysqlPlan) -> Result<Plan> {
    if plan.engine_id() != &owner.id() {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Plan::new(plan.into_parts().0)
}

fn bind_lock(wait: LiveLockWait) -> LockWait {
    let LiveLockWait { session, mode, resource, object, index } = wait;
    LockWait { session, mode, resource, object, index, native: None }
}

fn bind_change(change: culprit_mysql_knowledge::catalog::CatalogChange) -> ChangeEvent {
    use culprit_mysql_knowledge::catalog::CatalogChangeKind;

    let name = change.name.as_str();
    let (kind, action, table, object) = match &change.kind {
        CatalogChangeKind::Table => (EventKind::Table, EventAction::Changed, Some(name), None),
        CatalogChangeKind::View => (EventKind::Code, EventAction::Changed, None, Some(name)),
        CatalogChangeKind::Routine { created, .. } => {
            let action = if *created { EventAction::Created } else { EventAction::Changed };
            (EventKind::Code, action, None, Some(name))
        }
        CatalogChangeKind::Trigger { table } => {
            (EventKind::Code, EventAction::Created, Some(table.as_str()), Some(name))
        }
        CatalogChangeKind::Setting => (EventKind::Setting, EventAction::Changed, None, Some(name)),
    };
    let mut event = ChangeEvent::new(kind, EventSource::Database, name, &change.at, change.title()).action(action);
    event.table = table.map(str::to_owned);
    event.object = object.map(str::to_owned);
    event
}

fn bind_live(owner: ResolvedEngine, reply: LiveReply) -> LiveState {
    let locks = reply.lock_waits.into_iter().map(bind_lock).collect::<Vec<_>>();
    let blocking = culprit_core::blocking::analyze_in(owner.spec(), &reply.sessions, &locks, &[]);
    let waits = reply
        .wait_counts
        .into_iter()
        .map(|(category, count)| WaitStat {
            category,
            mechanism: None,
            wait_type: None,
            wait_ms: None,
            tasks: Some(count.into()),
        })
        .collect();
    LiveState {
        activity_census: None,
        session_census: None,
        notes: reply.notes,
        taken_at: reply.taken_at,
        sessions: reply.sessions,
        waits,
        session_actions: reply.session_actions,
        session_actions_note: None,
        session_action_route: None,
        blocking,
    }
}

#[cfg(test)]
mod tests {
    use super::{LiveLockWait, LiveReply, ReadObservation, ReaderObserver, SourceShutdown, bind_change, bind_live};
    use culprit_core::{
        ProviderReadCoverage, ProviderReadDisposition, ProviderReadKind, ProviderReadObservation,
        ProviderReaderDisposition, ProviderSetupAccounting,
    };

    #[test]
    fn catalog_change_binding_keeps_the_native_date_and_trigger_parent() {
        use culprit_core::{EventAction, EventKind, EventSource};
        use culprit_mysql_knowledge::catalog::{CatalogChange, CatalogChangeKind};

        let event = bind_change(CatalogChange {
            kind: CatalogChangeKind::Trigger { table: "sales.Orders".into() },
            name: "OrderAudit".into(),
            at: "2020-02-02T15:00:00Z".into(),
        });
        assert_eq!(event.id, "code:orderaudit:2020-02-02T15:00:00Z");
        assert_eq!(event.kind, EventKind::Code);
        assert_eq!(event.source, EventSource::Database);
        assert_eq!(event.action, Some(EventAction::Created));
        assert_eq!(event.table.as_deref(), Some("sales.Orders"));
        assert_eq!(event.object.as_deref(), Some("OrderAudit"));
        assert_eq!(event.title.text(), "Trigger OrderAudit on sales.Orders was created");
    }

    #[test]
    fn live_binding_builds_the_blocking_graph_from_the_settled_native_rows() {
        let owner = culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MYSQL).unwrap();
        let sessions = serde_json::from_value(serde_json::json!([
            {"id":"17", "state":"idle in transaction", "transaction_ms":1000.0},
            {"id":"23", "state":"active", "wait":"table lock", "waiting_on_lock":true, "blocked_by":"17"}
        ]))
        .unwrap();
        let live = bind_live(
            owner,
            LiveReply {
                taken_at: "2026-03-04T12:00:00Z".into(),
                sessions,
                notes: vec![],
                lock_waits: vec![LiveLockWait {
                    session: "23".into(),
                    mode: Some("X".into()),
                    resource: Some("TABLE".into()),
                    object: Some("shop.orders".into()),
                    index: None,
                }],
                wait_counts: vec![("Lock".into(), 1)],
                session_actions: vec![],
            },
        );
        assert_eq!(live.waits[0].tasks, Some(1.0));
        assert!(live.session_action_route.is_none());
        let blocking = live.blocking.unwrap();
        assert_eq!(blocking.chains[0].head, "17");
        assert_eq!(blocking.chains[0].lock.as_ref().unwrap().object.as_deref(), Some("shop.orders"));
    }

    #[test]
    fn mysql_reader_receipts_keep_absolute_work_and_abandon_unsettled_callbacks() {
        let engine = culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MYSQL).unwrap();
        for (finish, expected) in
            [(true, ProviderReaderDisposition::Quiescent), (false, ProviderReaderDisposition::Abandoned)]
        {
            let read =
                ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe)
                    .unwrap();
            let operation = read.operation().unwrap();
            let context = operation.context();
            context.complete_reader_coverage();
            let receipt = ReadObservation(context).reader_started(engine);
            let recorder = culprit_read::ReadMetricsRecorder::with_grammar(engine.grammar());
            let template = recorder.begin("SELECT private_control_canary");
            recorder.finish(
                template.as_deref(),
                std::time::Duration::ZERO,
                &culprit_read::ReadProgress::default(),
                &Default::default(),
            );
            let work = recorder.snapshot().unwrap();
            (receipt.checkpoint)(2, Some(work.clone()));
            (receipt.checkpoint)(2, Some(work));
            if finish {
                (receipt.settle)(SourceShutdown::Quiescent);
            } else {
                drop(receipt.settle);
            }
            let _ = operation.source_finished(
                &Ok::<(), culprit_core::Error>(()),
                ProviderReadDisposition::NotStarted,
                Ok(()),
            );
            let attempt = read.finish(Ok(()));
            let summary = attempt.acquisition().unwrap();
            assert_eq!(summary.readers.len(), 1);
            assert!(!serde_json::to_string(summary).unwrap().contains("private_control_canary"));
            assert_eq!(summary.readers[0].queries, Some(2));
            assert_eq!(summary.readers[0].setup_accounting, ProviderSetupAccounting::IncludedInReaderWork);
            assert_eq!(summary.readers[0].disposition, expected);
            assert_eq!(summary.coverage == ProviderReadCoverage::Complete, finish);
        }
    }
}
