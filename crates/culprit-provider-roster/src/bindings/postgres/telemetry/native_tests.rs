//! Full capture uses the common controller and files, not a provider-specific export path.

use culprit_postgres_knowledge::{
    diagnostic_incident::PostgresDiagnosticIncident,
    replication_errors::PostgresErrorInterval,
    retention::{CleanupHorizon, RetentionCoverage, RetentionSnapshot, RetentionSourceCoverage},
};

use super::*;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_admission::SourceGate;
use culprit_model::{
    error::{ErrorCode, Result},
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::RuntimeMetricKey,
};
use culprit_native_collector::collector::capture::SourceFactory;
use culprit_native_collector::collector::capture::collect_once;
use culprit_pgwire_host::BorrowedQuery;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, CollectionBudget, CollectionStatus, CollectionSubject,
    CollectionTarget, SourceShutdown,
};
use tokio_util::sync::CancellationToken;

mod caller_context;
mod cleanup;
mod copy;
mod jobs;
mod maintenance_waits;
mod metadata_queue;
mod normal_reads;
mod owned_fixture;
mod replication;
mod retained_activity;
mod scripted_rows;
mod short_blocker;
mod standby_errors;
mod subscription;

/// What changed between two captures, as the incidents record it.
fn error_intervals(
    before: &DiagnosticOriginalEvidence,
    after: &DiagnosticOriginalEvidence,
) -> Vec<PostgresErrorInterval> {
    let incidents = after.counter_frame().unwrap().changes_since(before.counter_frame());
    let interval = |incident| match incident {
        EngineIncident::Postgres(PostgresDiagnosticIncident::PostgresReplicationErrors { interval }) => *interval,
        other => panic!("expected an error interval, not {other:?}"),
    };
    incidents.into_iter().map(interval).collect()
}

fn spec() -> ConnectionSpec {
    culprit_postgres_provider::native_test_support::connection_spec()
}

struct Factory(crate::postgres::PostgresBinding);
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        culprit_native_collector::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0.telemetry_source(TelemetryRequest::Ordinary(request))
    }
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_instance_discovery_and_capture_share_identity_across_database_routes() {
    let specification = spec();
    let provider = crate::postgres::PostgresBinding::new(&specification).unwrap();
    let discovery = culprit_protocol::ResourceDiscoveryRequest {
        kind: SharedResourceKind::Instance,
        budget: CollectionBudget::default(),
    };
    let first = provider.telemetry_resources(&discovery).await.unwrap();
    assert_eq!(first.len(), 1);
    let offered = [SnapshotDataset::Operational, SnapshotDataset::NativeFailures].map(TelemetryCollection::Snapshot);
    assert_eq!(first[0].collections, offered);
    let mut peer = specification.copy_with_credentials();
    peer.database = Some("postgres".into());
    let peer = crate::postgres::PostgresBinding::new(&peer).unwrap();
    let second = peer.telemetry_resources(&discovery).await.unwrap();
    assert_eq!(first[0].identity, second[0].identity);
    let resource = first[0].identity.clone();
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: resource.clone() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let factory = Factory(provider);
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("instance");
    let manifest = collect_once(&SourceGate::default(), &factory, request.clone(), &output, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert!(
        manifest
            .description
            .as_ref()
            .is_some_and(|description| description.target == CollectionTarget::Shared(resource.clone()))
    );
    let file = &manifest.files[0];
    let records = std::fs::read_to_string(output.join(&file.file))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(!records.is_empty());
    for record in records {
        let TelemetryRecord::Operational(sample) = record.record else { panic!() };
        let culprit_core::ObservationBody::CounterSet(counters) = sample.body else { panic!() };
        assert_eq!(counters.scope, culprit_model::MeasurementScope::Server);
        assert!(counters.counters.iter().all(|counter| counter.scope == culprit_model::MeasurementScope::Server));
        assert!(!counters.identity.qualifiers.contains_key("dbid"));
        assert!(
            !["pg_stat_database", "pg_database", "pg_stat_database_conflicts", "pg_stat_subscription_stats"]
                .contains(&counters.identity.id.as_str())
        );
    }
    let mut wrong = request;
    let CollectionSubject::Shared { resource } = &mut wrong.subject else { panic!() };
    resource.native = NativeIdentity::new("another-instance");
    wrong.budget.max_queries = 3; // Session setup, route metadata and native instance identity; no statistics query.
    let failed = collect_once(
        &SourceGate::default(),
        &factory,
        wrong,
        &directory.path().join("wrong-instance"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(failed.status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
    assert_eq!(failed.source_queries, 3);
    assert_eq!(failed.files.iter().map(|file| file.rows).sum::<u32>(), 0);

    let mut limited_specification = specification;
    limited_specification.user = Some(std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap());
    limited_specification.password = Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").unwrap().into());
    let limited = crate::postgres::PostgresBinding::new(&limited_specification).unwrap();
    let visible = limited.telemetry_resources(&discovery).await.unwrap();
    assert_eq!(
        visible[0].identity, first[0].identity,
        "native identity does not require granting an administrator role"
    );
    let partial = collect_once(
        &SourceGate::default(),
        &Factory(crate::postgres::PostgresBinding::new(&limited_specification).unwrap()),
        manifest.request.clone(),
        &directory.path().join("restricted-memory"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        partial.status,
        CollectionStatus::Complete,
        "an unavailable allocation view must not erase readable instance counters"
    );
    let SourceObservation::Snapshot { snapshot: scope, .. } = &partial.description.as_ref().unwrap().observation else {
        panic!()
    };
    let memory = scope
        .sources
        .iter()
        .find(|source| source.source == culprit_postgres_knowledge::scan::SHARED_MEMORY_ALLOCATIONS)
        .unwrap();
    assert_eq!(memory.state, culprit_model::coverage::SourceState::Unavailable);
    assert_eq!(memory.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(memory.records, 0);
    assert!(
        scope
            .sources
            .iter()
            .any(|source| source.source == "pg_stat_bgwriter" && source.records > 0 && source.complete_scope)
    );
    let admin = culprit_postgres_provider::native_test_support::inspection::held_connector(&factory.0.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    admin.batch_execute("REVOKE EXECUTE ON FUNCTION pg_catalog.pg_control_system() FROM PUBLIC").await.unwrap();
    let denied = limited.telemetry_resources(&discovery).await;
    admin.batch_execute("GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO PUBLIC").await.unwrap();
    assert_eq!(denied.err().unwrap().code, ErrorCode::PermissionDenied);
    assert_eq!(
        limited.source_shutdown(),
        SourceShutdown::Quiescent,
        "permission failure must finish its native read before returning"
    );
}
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_streamed_statements_definitions_and_health_pass_through_common_capture() {
    let provider = crate::postgres::PostgresBinding::new(&spec()).unwrap();
    let admin = culprit_postgres_provider::native_test_support::inspection::held_connector(&provider.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    admin.batch_execute(&culprit_pgwire::rows::tagged("CREATE SCHEMA culprit_native;
       CREATE TABLE culprit_native.parent (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY);
       CREATE TABLE culprit_native.child (id bigserial PRIMARY KEY, parent_id bigint REFERENCES culprit_native.parent(id), note text DEFAULT 'private-literal', value integer);
       INSERT INTO culprit_native.parent DEFAULT VALUES;
       INSERT INTO culprit_native.child(parent_id,value) VALUES(1,1);
       ALTER TABLE culprit_native.child ADD CONSTRAINT positive_value CHECK (value>0) NOT VALID;
       CREATE TABLE culprit_native.partitioned(id integer) PARTITION BY RANGE(id);
       CREATE TABLE culprit_native.partition_zero PARTITION OF culprit_native.partitioned FOR VALUES FROM (0) TO (10);
       CREATE FUNCTION culprit_native.reject_writes() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''collector must never invoke a trigger''; END';
       CREATE TRIGGER reject_writes BEFORE INSERT ON culprit_native.child FOR EACH ROW EXECUTE FUNCTION culprit_native.reject_writes();
       ANALYZE culprit_native.child; ANALYZE culprit_native.parent; ANALYZE culprit_native.partitioned;
       SELECT pg_catalog.pg_create_physical_replication_slot('culprit_native_slot',false);")).await.unwrap();
    let mut read = BorrowedQuery(&admin);
    let (columns, more) = culprit_postgres_provider::native_test_support::inspection::columns(&mut read, 180_000)
        .await
        .unwrap()
        .into_parts();
    assert!(!more);
    assert!(columns.iter().any(|column| column.schema == "culprit_native"
        && column.name == "note"
        && column.default.as_deref().is_some_and(|value| value.contains("private-literal"))));
    assert!(
        culprit_postgres_provider::native_test_support::inspection::foreign_keys(&mut read)
            .await
            .unwrap()
            .into_parts()
            .0
            .iter()
            .any(|key| key.schema == "culprit_native" && key.ref_table == "parent")
    );
    let probe = culprit_postgres_provider::native_test_support::inspection::probe(
        &mut read,
        "127.0.0.1",
        culprit_postgres_provider::native_test_support::inspection::owner(),
    )
    .await
    .unwrap();
    assert!(
        culprit_postgres_provider::native_test_support::inspection::indexes(&mut read, &probe)
            .await
            .unwrap()
            .rows
            .iter()
            .any(|index| index.schema == "culprit_native" && index.is_primary_key)
    );
    assert!(
        culprit_postgres_provider::native_test_support::inspection::tables(&mut read, probe.version_num)
            .await
            .unwrap()
            .rows
            .iter()
            .any(|table| table.schema == "culprit_native" && table.name == "child")
    );
    let horizon = culprit_postgres_provider::native_test_support::inspection::held_connector(&provider.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    horizon
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ;SELECT count(*) FROM culprit_native.parent")
        .await
        .unwrap();
    // This session has nothing of Culprit's setup, so it shows what the server gives to everybody.
    let work_mem = "SELECT setting FROM pg_catalog.pg_settings WHERE name='work_mem'";
    let work_mem: String = admin.query_one(&culprit_pgwire::rows::tagged(work_mem), &[]).await.unwrap().get(0);
    for dataset in [
        SnapshotDataset::StatementCounters,
        SnapshotDataset::StatementDefinitions,
        SnapshotDataset::Operational,
        SnapshotDataset::Settings,
        SnapshotDataset::Tables,
        SnapshotDataset::Indexes,
        SnapshotDataset::Columns,
        SnapshotDataset::ForeignKeys,
        SnapshotDataset::CheckConstraints,
        SnapshotDataset::Objects,
        SnapshotDataset::Triggers,
        SnapshotDataset::Partitions,
        SnapshotDataset::Statistics,
        SnapshotDataset::Replication,
        SnapshotDataset::Sequences,
        SnapshotDataset::Cleanup,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("capture");
        let manifest = collect_once(
            &SourceGate::default(),
            &Factory(crate::postgres::PostgresBinding::new(&spec()).unwrap()),
            CollectionRequest {
                subject: culprit_protocol::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(dataset),
                budget: CollectionBudget {
                    page_rows: 2,
                    max_snapshot_rows: 10000,
                    max_pages: 1000,
                    ..Default::default()
                },
            },
            &output,
            &CancellationToken::new(),
        )
        .await
        .unwrap_or_else(|error| {
            let status = std::fs::read(output.join("manifest.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
            panic!(
                "{dataset:?}: {error:?}; status={:?}; stop={:?}",
                status.as_ref().and_then(|value| value.get("status")),
                status.as_ref().and_then(|value| value.get("stop"))
            )
        });
        assert_eq!(manifest.status, CollectionStatus::Complete, "{dataset:?}: {:?}", manifest.status);
        assert!(manifest.references.complete);
        let file = &manifest.files[0];
        assert!(file.rows > 0, "{dataset:?} must contain real native observations");
        let content = std::fs::read_to_string(output.join(&file.file)).unwrap();
        assert!(!content.contains("private-literal"), "raw default values must not escape into export");
        let records =
            content.lines().map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap()).collect::<Vec<_>>();
        assert_eq!(records.len(), file.rows as usize);
        let (mut listed, mut all) = (0, None);
        for exported in records {
            assert!(exported.record.is_valid());
            assert!(exported.record_id.is_some());
            match exported.record {
                TelemetryRecord::Operational(row) => match row.body {
                    culprit_core::ObservationBody::StatementCounterBlock(block) => {
                        listed += block.samples.len();
                        for sample in &block.samples {
                            let total = |key| sample.totals.iter().find(|metric| metric.key == key);
                            assert!(total(RuntimeMetricKey::CpuTime).is_none());
                            let calls = total(RuntimeMetricKey::Executions).unwrap().total.integer();
                            assert!(calls.is_none_or(|calls| calls == 0) || !sample.distributions.is_empty());
                        }
                    }
                    culprit_core::ObservationBody::StatementPopulation(population) => {
                        assert_eq!(population.scope, culprit_model::MeasurementScope::Database);
                        assert_eq!(population.since, None, "nobody read this database before");
                        assert!(all.replace(population.statements as usize).is_none(), "one record counts them all");
                    }
                    culprit_core::ObservationBody::CatalogCounters(set) => {
                        assert!(set.is_valid());
                    }
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_postgres_knowledge::facts::PostgresFact::Retention(holder),
                    )) => {
                        assert!(holder.is_valid());
                        assert!(!holder.horizons.is_empty());
                        assert_eq!(holder.code_ownership, PayloadUnavailable::NotCollected);
                    }
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_postgres_knowledge::facts::PostgresFact::RetentionCoverage(coverage),
                    )) => {
                        assert_eq!(dataset, SnapshotDataset::Cleanup);
                        assert!(coverage.is_valid());
                        assert_eq!(coverage.qualified_horizons, vec![CleanupHorizon::Data, CleanupHorizon::Catalog]);
                        assert!(!coverage.qualified_horizons.contains(&CleanupHorizon::SharedCatalog));
                    }
                    culprit_core::ObservationBody::CounterSet(set) => {
                        assert!(!set.counters.is_empty());
                        if dataset == SnapshotDataset::Operational {
                            assert_eq!(set.scope, culprit_model::MeasurementScope::Database);
                            assert!(
                                set.counters
                                    .iter()
                                    .all(|counter| counter.scope == culprit_model::MeasurementScope::Database)
                            );
                            assert!(set.identity.qualifiers.contains_key("dbid"));
                        }
                    }
                    _ => panic!("wrong PostgreSQL native fact"),
                },
                TelemetryRecord::ObjectDefinition(row) => {
                    assert!(matches!(
                        row.fact,
                        ObjectDefinitionFact::Statement(_) | ObjectDefinitionFact::NativeCatalog(_)
                    ))
                }
                TelemetryRecord::Replication(row) => {
                    let ReplicationFact::Native(sample) = row.fact else {
                        panic!("native PG replication");
                    };
                    assert!(sample.is_valid());
                    assert_eq!(sample.measurements.scope, culprit_model::MeasurementScope::Server);
                    assert_eq!(
                        sample.measurements.properties.get("name").map(String::as_str),
                        Some("culprit_native_slot")
                    );
                    assert!(
                        !sample.measurements.counters.iter().any(|value| value.key == "kept"),
                        "an unreserved slot has no restart LSN, not zero retained WAL"
                    );
                }
                TelemetryRecord::Setting(row) => {
                    assert_eq!(row.source, "pg_settings");
                    assert!(row.is_valid());
                    if row.name == "work_mem" {
                        assert_eq!(row.scope, culprit_model::MeasurementScope::Session);
                        assert_eq!(
                            row.native_source, None,
                            "our own session set it, and nothing else names where from"
                        );
                        assert!(
                            row.value.is_none(),
                            "pg_settings reports the effective value, not a separately persisted configuration"
                        );
                        assert_eq!(row.value_in_use.as_deref(), Some(work_mem.as_str()), "the server's, not ours");
                        assert_eq!(row.unit.as_deref(), Some("kB"));
                    }
                }
                _ => panic!("wrong PostgreSQL stream"),
            }
        }
        if dataset == SnapshotDataset::StatementCounters {
            assert!(listed > 0 && all.is_some_and(|all| listed <= all), "{listed} of {all:?} statements are listed");
        }
    }
    horizon.batch_execute("ROLLBACK").await.unwrap();
    let empty_directory = tempfile::tempdir().unwrap();
    let empty_output = empty_directory.path().join("empty-cleanup");
    let empty = collect_once(
        &SourceGate::default(),
        &Factory(crate::postgres::PostgresBinding::new(&spec()).unwrap()),
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup),
            budget: CollectionBudget::default(),
        },
        &empty_output,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(empty.status, CollectionStatus::Complete);
    let SourceObservation::Snapshot { snapshot: completion, .. } = &empty.description.as_ref().unwrap().observation
    else {
        panic!()
    };
    assert!(
        completion
            .sources
            .iter()
            .filter(|source| source.source != RetentionCoverage::SOURCE)
            .all(|source| source.state == culprit_model::coverage::SourceState::Empty && source.complete_scope)
    );
    let records = std::fs::read_to_string(empty_output.join(&empty.files[0].file))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1, "an empty native holder set still carries its qualification metadata");
    let TelemetryRecord::Operational(record) = &records[0].record else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::RetentionCoverage(qualification),
    )) = &record.body
    else {
        panic!()
    };
    let restored = RetentionSnapshot {
        holders: vec![],
        coverage: qualification.as_ref().clone(),
        sources: completion
            .sources
            .iter()
            .filter(|source| qualification.native_sources.contains(&source.source))
            .map(|source| RetentionSourceCoverage { source: source.source.clone(), state: source.state })
            .collect(),
    };
    assert!(restored.is_horizon_complete(CleanupHorizon::Data));
    assert!(restored.is_horizon_complete(CleanupHorizon::Catalog));
    assert!(!restored.is_horizon_complete(CleanupHorizon::SharedCatalog));
    let unsupported = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory {
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T01:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    };
    assert!(
        provider.telemetry_source(TelemetryRequest::Ordinary(&unsupported)).is_err(),
        "cumulative counters cannot impersonate native intervals"
    );
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_activity_persists_waiting_and_idle_metadata_before_optional_live_blocker_work() {
    use culprit_pgwire_host::read::QueryRead;
    let provider = crate::postgres::PostgresBinding::new(&spec()).unwrap();
    let admin = culprit_postgres_provider::native_test_support::inspection::held_connector(&provider.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    admin.batch_execute(&culprit_pgwire::rows::tagged("CREATE TABLE public.culprit_activity_fixture(id integer PRIMARY KEY,value integer); INSERT INTO public.culprit_activity_fixture VALUES(1,0)")).await.unwrap();
    let holder = culprit_postgres_provider::native_test_support::inspection::held_connector(&provider.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    holder.batch_execute("SET application_name='culprit-owner-fixture'; BEGIN; UPDATE public.culprit_activity_fixture SET value=1 WHERE id=1").await.unwrap();
    let owner_pid = holder.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get::<_, i32>(0).to_string();
    let waiter = culprit_postgres_provider::native_test_support::inspection::held_connector(&provider.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    waiter.batch_execute("SET application_name='culprit-blocked-fixture';SET lock_timeout='10s'").await.unwrap();
    let waiter_pid = waiter.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get::<_, i32>(0).to_string();
    let waiting = tokio::spawn(async move {
        let result =
            waiter.batch_execute("BEGIN;UPDATE public.culprit_activity_fixture SET value=2 WHERE id=1;ROLLBACK").await;
        (waiter, result)
    });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut read = BorrowedQuery(&admin);
    loop {
        let row = QueryRead::query(
            &mut read,
            &format!("SELECT wait_event_type FROM pg_catalog.pg_stat_activity WHERE pid={waiter_pid}"),
            1,
        )
        .await
        .unwrap();
        if row.first().is_some_and(|row| row.text("wait_event_type").as_deref() == Some("Lock")) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "fixture waiter must reach its native lock wait");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    };
    let factory = Factory(crate::postgres::PostgresBinding::new(&spec()).unwrap());
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("blocked");
    let manifest = collect_once(&SourceGate::default(), &factory, request.clone(), &first, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert!(manifest.references.complete);
    let records = |manifest: &CollectionManifest, directory: &std::path::Path| {
        let files = manifest.files.iter().map(|file| std::fs::read_to_string(directory.join(&file.file)).unwrap());
        let rows = files.flat_map(|file| {
            file.lines().map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap().record).collect::<Vec<_>>()
        });
        rows.map(|record| match record {
            TelemetryRecord::Activity(row) => row,
            _ => panic!("a poll holds nothing but sessions"),
        })
        .collect::<Vec<_>>()
    };
    let observations = records(&manifest, &first);
    let blocked = observations.iter().find(|row| row.key.session.id == waiter_pid).expect("native blocked statement");
    assert_eq!(blocked.blocking_status, ActivityBlockingStatus::Unknown);
    assert_eq!(blocked.wait.as_ref().unwrap().native_type.as_deref(), Some("Lock: transactionid"));
    assert!(blocked.wait.as_ref().unwrap().owners.is_empty());
    assert!(blocked.statement_identity.is_some());
    assert!(matches!(blocked.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
    assert!(blocked.request_counters.as_ref().unwrap().cpu_ms.is_none());
    assert!(blocked.wait.as_ref().unwrap().resources.is_none(), "the lock walk is a later investigation");
    let owner = observations.iter().find(|row| row.key.session.id == owner_pid).expect("idle blocker context");
    assert!(owner.idle && owner.key.transaction.is_some());
    assert_eq!(
        manifest.description.as_ref().unwrap().observation.activity().unwrap().population,
        ActivityPopulation::ClientBackends
    );
    let live = crate::postgres::interactive::bind_sessions(provider.0.engine(), provider.0.live().await.unwrap());
    assert_eq!(
        live.sessions.iter().find(|row| row.id == waiter_pid).unwrap().blocked_by.as_deref(),
        Some(owner_pid.as_str())
    );
    assert!(live.blocking.is_some(), "Live already carries the graph, so the engine need not read pg_locks again");
    holder.batch_execute("ROLLBACK").await.unwrap();
    waiting.await.unwrap().1.unwrap();
    let quiet = directory.path().join("quiet");
    let healthy =
        collect_once(&SourceGate::default(), &factory, request, &quiet, &CancellationToken::new()).await.unwrap();
    assert_eq!(healthy.status, CollectionStatus::Complete);
    assert!(
        healthy.files.iter().map(|file| file.rows).sum::<u32>() >= 2,
        "ordinary idle clients remain baseline evidence after the lock has ended"
    );
    assert!(healthy.description.as_ref().unwrap().observation.activity().unwrap().coverage.complete_scope);
    // The statement names `pg_locks` for the polls in which somebody waits. The provider's live test
    // `native_poll_goes_through_the_locks_once_if_somebody_waits_and_never_otherwise` proves that this one didn't read it.
    let statements = serde_json::to_string(&healthy).unwrap();
    assert!(statements.contains("pg_stat_activity"), "the manifest keeps what the poll asked");
    assert!(!statements.contains("pg_blocking_pids"), "a poll without a wait never asks who blocks whom");
    for row in records(&healthy, &quiet) {
        assert_ne!(row.waiting_on_lock, Some(true));
        assert!(
            row.wait.is_none_or(|wait| wait.elapsed_ms.is_none()),
            "nobody waits for a lock, so no wait has a start"
        );
    }
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn native_temporary_work_matches_scan_and_capture_without_executing_application_plans() {
    let provider = crate::postgres::PostgresBinding::new(&spec()).unwrap();
    let admin = culprit_postgres_provider::native_test_support::inspection::held_connector(&provider.0)
        .connect_unconfigured()
        .await
        .unwrap()
        .into_fixture_client();
    // Deliberately generate bounded temporary work only in this disposable fixture. Collection changes no settings
    // and never executes the recorded statement or an EXPLAIN plan to obtain these native counters.
    admin
        .batch_execute(
            "BEGIN;
        SET LOCAL work_mem='64kB';
        SET LOCAL max_parallel_workers_per_gather=0;
        SET LOCAL track_io_timing=on;
        SELECT length(string_agg(repeat(md5(n::text),4),'|' ORDER BY repeat(md5(n::text),4)))
          FROM generate_series(1,12000) n /* culprit_temporary_actor */;
        COMMIT;",
        )
        .await
        .unwrap();
    let mut read = BorrowedQuery(&admin);
    let probe = culprit_postgres_provider::native_test_support::inspection::probe(
        &mut read,
        "127.0.0.1",
        culprit_postgres_provider::native_test_support::inspection::owner(),
    )
    .await
    .unwrap();
    let workload = culprit_postgres_provider::native_test_support::inspection::statement_workload(
        &mut read,
        &probe,
        &culprit_model::snapshot_options::SnapshotOptions { plans: 0, top_queries: 100, ..Default::default() },
    )
    .await
    .unwrap()
    .unwrap();
    let query = workload
        .queries
        .iter()
        .find(|query| query.text.contains("/* culprit_temporary_actor */"))
        .expect("the native application statement remains identifiable without executing its plan");
    let native_identity = query.native_identity.as_ref().expect("the scan retains this complete native entry identity");
    let work = query.temporary_work.as_ref().unwrap();
    let culprit_model::workload::StatementTemporaryWork::BlockIo {
        bytes_per_block,
        read_blocks,
        written_blocks,
        read_time_ms,
        write_time_ms,
        ..
    } = work
    else {
        panic!("native temporary blocks, not a reservation or table count")
    };
    let block_bytes =
        culprit_pgwire_host::rows::query_one(&admin, "SELECT current_setting('block_size') AS block_bytes")
            .await
            .unwrap()
            .unwrap()
            .string("block_bytes")
            .parse::<u32>()
            .unwrap();
    assert_eq!(*bytes_per_block, Some(block_bytes));
    assert!(read_blocks.unwrap().get() > 0);
    assert!(written_blocks.unwrap().get() > 0);
    assert!(
        read_time_ms.is_some() && write_time_ms.is_some(),
        "native timers remain reported totals, not elapsed shares"
    );
    assert!(query.plan.is_none() && query.plans.is_empty());
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("statement-work");
    let manifest = collect_once(
        &SourceGate::default(),
        &Factory(crate::postgres::PostgresBinding::new(&spec()).unwrap()),
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
            budget: CollectionBudget { max_snapshot_rows: 10000, max_pages: 1000, ..Default::default() },
        },
        &output,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    let mut captured = None;
    for file in &manifest.files {
        for line in std::fs::read_to_string(output.join(&file.file)).unwrap().lines() {
            let row: ExportedRecord = serde_json::from_str(line).unwrap();
            let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::StatementCounterBlock(block),
                ..
            }) = row.record
            else {
                continue;
            };
            for sample in block.samples.into_iter().filter(|sample| &sample.identity == native_identity) {
                assert!(captured.is_none(), "one native role/top-level entry belongs to this fixture statement");
                captured = Some(sample);
            }
        }
    }
    let captured = captured.expect("the existing native capture retains the same statement resource facts");
    assert_eq!(captured.temporary_work("pg_stat_statements").unwrap(), vec![work.clone()]);
    assert_eq!(captured.scope, culprit_model::MeasurementScope::Database);
    assert!(matches!(captured.reset, culprit_model::time::ResetMarker::At(_)));
    assert!(captured.identity.qualifiers.contains_key("userid"));
    assert!(captured.identity.qualifiers.contains_key("toplevel"));
    assert!(captured.identity.qualifiers.contains_key("stats_since"));
}

use crate::ScanSource;
