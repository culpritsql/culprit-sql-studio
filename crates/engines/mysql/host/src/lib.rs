//! Bind the MySQL driver's settled replies at the installed provider boundary.
mod captures;
#[cfg(test)]
mod real_server;
mod snapshot;

use std::sync::Arc;

use culprit_core::{
    ChangeEvent, ListedLocks, LiveState, LockWait, QueryProgress, SnapshotAcquisition, WaitSample, WaitStat,
};
use culprit_model::{ComponentVersion, NativeIdentity};
use culprit_model::{
    Engine, ServerInfo, SessionAction,
    changes::{Period, PeriodData},
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_mysql_provider::{
    DECLARED_READS, LiveLockWait, LiveReply, MysqlNativeSource, MysqlPlan, MysqlProvider, compiled_read_signature,
    component_version,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::{RecordedStatement, SessionActionOutcome, SessionActionTarget, connection::ConnectionSpec};
use culprit_provider_contract::{
    BuiltinSafety, Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReadContext, ProviderReads,
    SourceProfileAdmission, TelemetryProvider, TelemetryRequest,
};
use culprit_read::{ReaderObservation, ReaderObserver};

pub fn declaration() -> ProviderDeclaration {
    ProviderDeclaration {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        reads: DECLARED_READS,
        construction: ProviderConstructionPolicy::DeferredNativeWork,
        open: |spec, owner, context| Ok(Box::new(MysqlBinding::open(spec, owner, context)?)),
        recipes: recipe_catalog(),
        builtin_safety: Some(BuiltinSafety {
            component: component_version(),
            verifier: Arc::new(verify_builtin_safety),
        }),
        profile_selectors: captures::mysql_profile_selectors(),
        cost_qualification: None,
    }
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::captures::bind_mysql_frozen;
}

struct MysqlBinding(MysqlProvider);

fn recipe_catalog() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    captures::mysql_read_catalog(component_version(), compiled_read_signature)
}

fn verify_builtin_safety(policy: &culprit_core::telemetry::BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(&recipe_catalog()))
}

impl MysqlBinding {
    fn open(spec: &ConnectionSpec, owner: Engine, context: ProviderReadContext) -> Result<Self> {
        let observer =
            context.is_observed().then(|| -> Arc<dyn ReaderObserver> { Arc::new(ReadObservation(context.clone())) });
        let driver = MysqlProvider::new_in(spec, owner, observer)?;
        context.complete_reader_coverage();
        Ok(Self(driver))
    }
}

struct ReadObservation(ProviderReadContext);

impl ReaderObserver for ReadObservation {
    fn reader_started(&self, owner: Engine) -> ReaderObservation {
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
impl ProviderReads for MysqlBinding {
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
        self.0
            .acquire(connection, options, culprit_core::telemetry::check_mysql_event_wire_size)
            .await
            .and_then(snapshot::bind)
    }
    async fn lock_waits(&self) -> Result<ListedLocks> {
        let waits = self.0.lock_waits().await?;
        Ok(ListedLocks::without_cost(waits.into_iter().map(bind_lock).collect()))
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
        self.0.query_progress(session, with_plan).await.and_then(captures::bind_mysql_progress)
    }
}

#[async_trait::async_trait]
impl Provider for MysqlBinding {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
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

impl MysqlBinding {
    fn ordinary_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        let (selection, request) = captures::prepare_mysql_capture(request)?;
        bind_native_source(self.0.open_capture(selection, &request.budget)?, &request)
    }
    fn builtin_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &SourceProfileAdmission,
    ) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        let policy = profile
            .builtin_policy()
            .ok_or_else(|| culprit_model::error_detail::CollectionStop::SourceChanged.error())?;
        if !verify_builtin_safety(policy)? {
            return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
        }
        let (selection, guard) =
            captures::admit_mysql_profile_declaration(request, policy, &profile.selector(), || {
                profile.open_guard(request)
            })?;
        let policy = policy.clone();
        let native = culprit_mysql_provider::MysqlNativeProfile::builtin(guard, move || verify_builtin_safety(&policy));
        bind_native_source(self.0.open_profiled_capture(selection, &request.budget, native)?, request)
    }
}

#[async_trait::async_trait]
impl TelemetryProvider for MysqlBinding {
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_sessions(journal);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.0.lost_read(sessions).await
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        match input {
            TelemetryRequest::Ordinary(request) => self.ordinary_source(request),
            TelemetryRequest::Profiled { profile, .. } if profile.qualification().is_some() => {
                Err(culprit_model::error::Error::new(
                    culprit_model::error::ErrorCode::Unsupported,
                    culprit_model::t!("collection.unsupported"),
                ))
            }
            TelemetryRequest::Profiled { request, profile } => self.builtin_source(request, profile),
        }
    }

    async fn telemetry_resources(
        &self,
        request: &culprit_protocol::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        use captures::{bind_mysql_instance, mysql_instance_discovery_budget};
        self.0
            .discover_instance(mysql_instance_discovery_budget(request)?, |instance| {
                bind_mysql_instance(request, instance)
            })
            .await
    }
}

fn bind_native_source(
    source: MysqlNativeSource,
    request: &culprit_core::telemetry::CollectionRequest,
) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
    use captures::{MysqlPageBinding, bind_mysql_frozen};
    use culprit_read::{FrozenSource, SnapshotSource};
    match source {
        MysqlNativeSource::Frozen(reader) => Ok(Box::new(FrozenSource::bind(reader, bind_mysql_frozen, request)?)),
        MysqlNativeSource::Paged(reader) => Ok(Box::new(SnapshotSource::new(reader, MysqlPageBinding, request)?)),
    }
}

fn bind_plan(owner: Engine, plan: MysqlPlan) -> Result<Plan> {
    if plan.engine_id() != &owner.id() {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Plan::new(plan.into_parts().0)
}

fn bind_lock(wait: LiveLockWait) -> LockWait {
    let LiveLockWait { session, mode, resource, object, index } = wait;
    LockWait { session, mode, resource, object, index, native: None }
}

fn bind_live(owner: Engine, reply: LiveReply) -> LiveState {
    let locks = reply.lock_waits.into_iter().map(bind_lock).collect::<Vec<_>>();
    let blocking = culprit_core::blocking::analyze_in(owner.spec(), &reply.sessions, &locks, &reply.transactions);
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
        finished: Default::default(),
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
    use super::{LiveLockWait, LiveReply, ReadObservation, ReaderObserver, SourceShutdown, bind_live};
    use culprit_core::telemetry::NativeDataset;
    use culprit_protocol::provider_observation::{
        ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting,
    };
    use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};
    use culprit_provider_contract::ProviderReadObservation;

    #[test]
    fn retained_catalog_binding_keeps_qualified_identity_and_exact_non_null_gauges() {
        use culprit_core::{Observation, ObservationBody, telemetry::TelemetryRecord};
        use culprit_model::{Counter, NativeIdentity};
        use culprit_mysql_knowledge::catalog::{CatalogRow, Kind};
        let identity = NativeIdentity::new(r#"["orders"]"#).qualified("schema", "warehouse");
        let table = CatalogRow::Table {
            name: "orders".into(),
            engine: Some("InnoDB".into()),
            row_estimate: Some(Counter::new(9_007_199_254_740_993)),
            data_bytes: Some(Counter::new(0)),
            index_bytes: None,
            has_pk: Some(true),
        };
        let row = Kind::Tables
            .retained_row("warehouse", &table, |column| {
                Ok(match column {
                    "name" => Some("orders".into()),
                    "engine" => Some("InnoDB".into()),
                    "has_pk" => Some("1".into()),
                    "table_type" => Some("BASE TABLE".into()),
                    _ => None,
                })
            })
            .unwrap();
        let bound = TelemetryRecord::from_catalog(Kind::Tables.source(), row).unwrap();
        assert!(bound.is_valid());
        let TelemetryRecord::Operational(Observation { body: ObservationBody::CatalogCounters(bound), .. }) = bound
        else {
            panic!("expected native catalog counters")
        };
        assert_eq!(bound.catalog.identity, identity);
        assert_eq!(bound.counters.counters.len(), 2);
        assert_eq!(bound.counters.counters[0].value.integer(), Some(9_007_199_254_740_993));
        assert_eq!(bound.counters.counters[1].value.integer(), Some(0));
    }

    #[test]
    fn retained_routine_binding_keeps_native_namespaces_without_definition_text() {
        use culprit_core::telemetry::{ObjectDefinitionFact, TelemetryRecord};
        use culprit_mysql_knowledge::catalog::{CatalogRow, Kind};
        let bind = |routine_type: &str| {
            let routine = CatalogRow::Routine {
                name: "summarize_orders".into(),
                routine_type: routine_type.into(),
                data_type: None,
                security_type: None,
                deterministic: None,
                sql_data_access: None,
            };
            let row = Kind::Objects
                .retained_row("warehouse", &routine, |column| {
                    Ok(match column {
                        "name" => Some("summarize_orders".into()),
                        "routine_type" => Some(routine_type.into()),
                        _ => None,
                    })
                })
                .unwrap();
            let TelemetryRecord::ObjectDefinition(record) =
                TelemetryRecord::from_catalog(Kind::Objects.source(), row).unwrap()
            else {
                panic!("expected native routine definition metadata")
            };
            let ObjectDefinitionFact::NativeCatalog(catalog) = record.fact else {
                panic!("expected native catalog identity")
            };
            assert!(catalog.definition.is_none());
            assert!(!catalog.properties.contains_key("routine_definition"));
            record.key
        };
        assert_ne!(bind("PROCEDURE"), bind("FUNCTION"));
    }

    #[test]
    fn retained_digest_definition_without_text_has_no_origin_or_template() {
        use culprit_core::telemetry::{
            CollectionDescription, PagedSnapshotDescription, SnapshotDataset, SourceObservation,
        };
        use culprit_model::workload::StatementOrigin;
        use culprit_model::{
            DatabaseIdentity, NativeQueryIdentity, SourceContinuity,
            plan::{DefinitionPayload, PayloadUnavailable},
        };
        use culprit_mysql_knowledge::digest_history::{DigestDefinition, MYSQL_DIGEST_SOURCE};
        use culprit_protocol::SourcePartition;

        let identity = NativeQueryIdentity {
            query_id: "0123456789abcdef0123456789abcdef".into(),
            qualifiers: [("schema".into(), "shop".into())].into(),
        };
        let observed_from = "2020-01-01T00:00:00Z";
        let source = CollectionDescription {
            target: DatabaseIdentity::server(culprit_mysql_knowledge::ID, "shop", "fixture.invalid", 3306, None).into(),
            partition: SourcePartition::Target,
            source: MYSQL_DIGEST_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: SnapshotDataset::StatementDefinitions,
                observed_from: observed_from.into(),
                sources: vec![MYSQL_DIGEST_SOURCE.into()],
            }),
        };
        for (bytes, reason) in [(None, PayloadUnavailable::Missing), (Some("1025"), PayloadUnavailable::Oversized)] {
            let sql = DefinitionPayload::Unavailable { reason };
            let bound = DigestDefinition {
                identity: identity.clone(),
                sql: sql.clone(),
                source_text_bytes: bytes.map(str::to_owned),
            }
            .bind(&source)
            .unwrap();
            assert!(bound.is_valid());
            assert_eq!(bound.sql, sql);
            assert_eq!(bound.origin, StatementOrigin::Unknown);
            assert!(bound.monitoring_template_id.is_none());
            assert_eq!(bound.source_text_bytes.as_deref(), bytes);
        }
    }

    #[test]
    fn native_instance_profiles_bind_only_their_own_retained_datasets() {
        use crate::captures::bind_mysql_instance;
        use culprit_core::telemetry::{SnapshotDataset, TelemetryCollection};
        use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
        use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
        use culprit_mysql_knowledge::resource_discovery::{DiscoveredInstance, InstanceRead};
        let identity = SharedResourceIdentity {
            engine: culprit_mysql_knowledge::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mysql-server")
                .qualified("server_uuid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        };
        let request = culprit_protocol::ResourceDiscoveryRequest {
            kind: SharedResourceKind::Instance,
            budget: Default::default(),
        };
        for (reads, expected) in [
            (
                vec![InstanceRead::NativeFailures, InstanceRead::SessionMemory, InstanceRead::GroupReplication],
                vec![
                    SnapshotDataset::NativeFailures,
                    SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::SessionMemory)),
                    SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication)),
                ],
            ),
            (
                vec![InstanceRead::Galera, InstanceRead::ThreadPool],
                vec![SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::Galera)), SnapshotDataset::Operational],
            ),
        ] {
            let at = "2026-11-13T10:00:00.123456Z";
            let bound = bind_mysql_instance(
                &request,
                DiscoveredInstance { identity: identity.clone(), reads, observed_at: at.into() },
            )
            .unwrap();
            assert_eq!(bound.len(), 1);
            assert_eq!(bound[0].identity, identity);
            assert_eq!(bound[0].observed_at, at);
            assert_eq!(
                bound[0].collections,
                expected.into_iter().map(TelemetryCollection::Snapshot).collect::<Vec<_>>(),
            );
        }
    }

    #[test]
    fn catalog_change_binding_keeps_the_native_date_and_trigger_parent() {
        use culprit_model::events::{EventAction, EventKind, EventSource, EventTable};
        use culprit_mysql_knowledge::catalog::{CatalogChange, CatalogChangeKind};

        let change = CatalogChange {
            kind: CatalogChangeKind::Trigger { table: EventTable::new("sales", "Orders"), name: "OrderAudit".into() },
            at: "2020-02-02T15:00:00Z".into(),
        };
        let event = culprit_core::ChangeEvent::from_catalog_change(change.into_event());
        assert_eq!(event.id, "code:orderaudit:2020-02-02T15:00:00Z");
        assert_eq!(event.kind, EventKind::Code);
        assert_eq!(event.source, EventSource::Database);
        assert_eq!(event.action, Some(EventAction::Created));
        assert_eq!(event.table, Some(EventTable::new("sales", "Orders")));
        assert_eq!(event.object.as_deref(), Some("OrderAudit"));
        assert_eq!(event.title.text(), "Trigger OrderAudit on sales.Orders was created");
    }

    #[test]
    fn live_binding_builds_the_blocking_graph_from_the_settled_native_rows() {
        let owner =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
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
                transactions: vec![],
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
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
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
                &Ok::<(), culprit_model::error::Error>(()),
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

#[cfg(test)]
mod recipe_tests;

#[cfg(test)]
mod archive_sources_tests {
    use culprit_mysql_provider::sources::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_mysql_knowledge::ID).unwrap();
        let declared = culprit_core::own_policies(&owner.id()).sources.archive.iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        // Galera keeps coverage in its own retained report.
        let dedicated = [GALERA.name];
        expected.retain(|source| !dedicated.contains(source));
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
