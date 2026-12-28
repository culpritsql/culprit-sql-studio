use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    plan::DefinitionPayload,
};
use culprit_protocol::{CollectionStatus, QueryHistoryPopulationBinding, TelemetryStream};
mod query_wait_fragments;
mod replication;
mod rowgroups_backup;
mod runtime_fragments;
mod source_overhead;
mod suspect_pages;
mod table_full_text;
mod table_memory;
mod tempdb_metadata_memory;
use super::*;
use crate::capture_fixtures::page_server_reads::page_server_read_evidence_cases;
use culprit_model::{error::ErrorDetail, limits::OperationGuard};
use culprit_mssql_portable::reports::compilation::QueryStoreStatementBinding;
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
mod snapshots;

fn fixture_route(id: &str) -> LocalCaptureRoute<'_> {
    LocalCaptureRoute {
        id,
        generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION,
    }
}

/// The labels and values that one saved read was explained with.
fn section(analysis: &LocalSnapshotAnalysis) -> &culprit_model::GenericSection {
    let LocalSnapshotReport::Engine(report) = analysis.report() else { panic!("a report that only one engine has") };
    crate::capture_fixtures::own_reports::labels(report)
}

const PAGE_SERVER_READS: LocalCaptureAnalysisKind = LocalCaptureAnalysisKind::Engine(
    culprit_core::EngineReportKind::Mssql(culprit_mssql::own_reports::MssqlReportKind::PageServerReads),
);
const QUERY_WAIT_FRAGMENTS: LocalCaptureAnalysisKind = LocalCaptureAnalysisKind::Engine(
    culprit_core::EngineReportKind::Mssql(culprit_mssql::own_reports::MssqlReportKind::QueryWaitFragments),
);
const RUNTIME_FRAGMENTS: LocalCaptureAnalysisKind = LocalCaptureAnalysisKind::Engine(
    culprit_core::EngineReportKind::Mssql(culprit_mssql::own_reports::MssqlReportKind::RuntimeFragments),
);

fn page_reads(
    result: &LocalOwnQueryHistory,
) -> &culprit_mssql::query_store::page_server_reads::report::CapturedPageServerReadReport {
    let culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::PageServerReads(report)) =
        result.report()
    else {
        panic!("expected page-server reads report")
    };
    report
}

async fn read(reader: &OutboxCaptureReader, id: &str) -> Result<LocalOwnQueryHistory> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: id,
            analysis: PAGE_SERVER_READS,
            operation: guard.handle(),
        })
        .await?;
    let LocalCapturedAnalysis::QueryHistory(result) = result else { panic!("requested page-server analysis") };
    Ok(*result)
}

#[tokio::test]
async fn one_canonical_local_capture_reuses_the_archive_view_and_preserves_every_native_case() {
    for case in page_server_read_evidence_cases() {
        let name = case.name;
        let original = case.source.clone();
        let fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
        assert_eq!(fixture.manifest.status, CollectionStatus::Complete, "{name}");
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let result = read(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
        let report = page_reads(&result);
        assert!(report.read_complete, "{name}");
        assert_eq!(
            report.selected_rows,
            fixture
                .manifest
                .files
                .iter()
                .find(|file| file.stream == TelemetryStream::QueryRuntime)
                .map(|file| file.rows)
        );
        assert_eq!(report.reference_coverage.as_deref(), Some(&fixture.manifest.references));
        assert_eq!(result.bytes_read(), fixture.original_bytes());
        assert_eq!(result.history_from(), original.query_history().unwrap().interval.from);
        assert_eq!(result.history_until(), original.query_history().unwrap().interval.until);
        let runtime = report.runtime_read.as_deref().unwrap();
        assert_eq!(runtime.capture, fixture.manifest.capture);
        if name == "empty" {
            assert!(report.entries.is_empty());
        }
        if name == "native_fragment" {
            assert_eq!(report.entries[0].executions, "9007199254740993");
            assert!(matches!(&report.entries[0].identity,
                culprit_mssql::query_store::page_server_reads::report::CapturedPageServerReadEntryIdentity::RuntimeFragment { reference, .. }
                if reference.is_informational()));
        }
        if name == "single_fragment_with_definitions" {
            assert_eq!(report.entries[0].statement.as_ref().unwrap().binding, QueryStoreStatementBinding::Captured);
        }
    }
}

#[tokio::test]
async fn only_an_exact_original_definition_binding_may_provide_a_bounded_redacted_preview() {
    let mut case = page_server_read_evidence_cases()
        .into_iter()
        .find(|case| case.name == "single_fragment_with_definitions")
        .unwrap();
    for record in &mut case.records {
        if let TelemetryRecord::QueryDefinition(definition) = record {
            definition.sql = DefinitionPayload::sql_with_grammar(
                &format!(
                    "SELECT '{}' AS secret, {} FROM dbo.orders WHERE tenant_id=9371",
                    "private-literal-canary",
                    vec!["column_name"; 100].join(",")
                ),
                crate::fixture_admission::fixture_engine(culprit_portable_roster::engine_ids::MSSQL).grammar(),
            );
        }
    }
    let fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let result = read(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
    let statement = page_reads(&result).entries[0].statement.as_ref().unwrap();
    assert_eq!(statement.binding, QueryStoreStatementBinding::Captured);
    let preview = statement.preview.as_deref().unwrap();
    assert!(preview.chars().count() <= 512);
    assert!(statement.preview_truncated);
    assert!(!preview.contains("private-literal-canary"));
    assert!(!preview.contains("9371"));
}

#[tokio::test]
async fn canonical_verification_and_projection_preserve_the_requested_language_without_changing_native_counts() {
    let case = page_server_read_evidence_cases().remove(0);
    let fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let result =
        culprit_model::i18n::scope_async("fr", read(&reader, &fixture.manifest.capture.observation_id)).await.unwrap();
    assert_eq!(
        page_reads(&result).title,
        culprit_model::i18n::scope("fr", || culprit_model::t!("view.page_server_reads.title"))
    );
    assert_ne!(
        page_reads(&result).title,
        culprit_model::i18n::scope("en", || culprit_model::t!("view.page_server_reads.title"))
    );
    assert_eq!(page_reads(&result).entries[0].executions, "9007199254740993");
}

#[tokio::test]
async fn startup_directory_is_lazy_and_never_bypasses_an_existing_owner() {
    let case = page_server_read_evidence_cases().remove(0);
    let mut fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
    let reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let error = culprit_model::i18n::scope_async("fr", read(&reader, &fixture.manifest.capture.observation_id))
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::Locked)));
    assert_eq!(error.message, culprit_model::i18n::scope("fr", || culprit_model::t!("outbox.locked")));
    drop(fixture.outbox.take());
    let result = read(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
    assert_eq!(page_reads(&result).observed_rows, 1);
    let missing = fixture.directory.join("not-created-by-construction");
    let _reader = OutboxCaptureReader::directory(
        missing.clone(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    assert!(!missing.exists());
}

#[tokio::test]
async fn observed_window_and_unknown_population_metadata_never_become_a_complete_catalog() {
    for observed in [true, false] {
        let mut case = page_server_read_evidence_cases().remove(0);
        let SourceObservation::QueryHistory(history) = &mut case.source.observation else { panic!() };
        let expected = if observed {
            let membership = culprit_model::workload::RuntimePopulationMembership::ObservedWindow {
                from: culprit_model::UtcInstant::parse(&history.interval.from).unwrap(),
                until: culprit_model::UtcInstant::parse(&history.interval.until).unwrap(),
            };
            history.population_catalog.as_mut().unwrap().membership = membership.clone();
            Some(membership)
        } else {
            history.population_catalog = None;
            history.population_binding = QueryHistoryPopulationBinding::Unknown;
            None
        };
        let fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
        assert_eq!(fixture.manifest.status, CollectionStatus::Complete);
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let result = read(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
        assert_eq!(result.population_membership(), expected.as_ref());
        assert_eq!(page_reads(&result).entries[0].executions, "9007199254740993");
    }
}

#[tokio::test]
async fn journal_scope_and_queued_cancellation_cannot_return_another_connections_originals() {
    let case = page_server_read_evidence_cases().remove(0);
    let fixture = LocalCaptureFixture::query_history(case.source, case.records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let error = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("different-connection")),
            connection: "different-connection",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: PAGE_SERVER_READS,
            operation: guard.handle(),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
    let permit = reader.readers.acquire().await.unwrap();
    let operation = guard.handle();
    drop(guard);
    let error = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: PAGE_SERVER_READS,
            operation,
        })
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    drop(permit);
    assert!(read(&reader, &fixture.manifest.capture.observation_id).await.is_ok());
}

mod hyperscale_log_components;
mod memory_clerks;

mod blocking;
mod settlement;

mod session_census;

mod instance_resources;

mod group_replication;

mod galera;

mod node_resources;

mod pool_settings;

mod managed_instance_resources;

mod wait_counters;

mod incident_history;

#[tokio::test]
async fn scoped_capture_refuses_replaced_edited_and_unbound_routes_before_projection() {
    use culprit_model::error::ErrorCode;
    use culprit_native_collector::collector::analytical::test_support::SourceAcquisitionCase;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let home = tempfile::tempdir().unwrap();
    let workspace = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let connection = "local-evidence";
    let draft =
        |input: &str| crate::NewConnection { name: connection.into(), input: input.into(), ..Default::default() };
    workspace.connections().add(draft("mssql://reader@original.example.test/orders")).unwrap();
    let grant = workspace.agent_read(connection).unwrap();
    let route = grant.local_capture_route();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        connection,
        SourceAcquisitionCase::Complete,
        Some(CaptureRoute { id: route.id, generation: route.generation }),
    )
    .await;
    let projections = Arc::new(AtomicUsize::new(0));
    let mut reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    reader.projection_boundary = Some(Arc::new({
        let projections = projections.clone();
        move || {
            projections.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }));
    let operation = OperationGuard::new(reader.timeout()).unwrap();
    let request = |route| LocalCaptureRequest {
        connection,
        route: Some(route),
        observation_id: &fixture.manifest.capture.observation_id,
        operation: operation.handle(),
        analysis: LocalCaptureAnalysisKind::SourceOverhead,
    };

    reader.analyze(request(grant.local_capture_route())).await.unwrap();
    assert_eq!(projections.load(Ordering::SeqCst), 1);

    // Remove the artifact after the successful control. No refusal below may attempt to inspect it.
    let path = fixture.capture_directory.join("manifest.json");
    let held = fixture.capture_directory.join("held-for-test.json");
    std::fs::rename(&path, &held).unwrap();
    workspace.connections().set_environment(connection, culprit_model::Environment::Production).unwrap();
    let edited = workspace.agent_read(connection).unwrap();
    let refused = reader.analyze(request(edited.local_capture_route())).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::NotFound);
    workspace.connections().replace(draft("mssql://reader@replacement.example.test/orders")).unwrap();
    let replacement = workspace.agent_read(connection).unwrap();
    let refused = reader.analyze(request(replacement.local_capture_route())).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(projections.load(Ordering::SeqCst), 1, "read the predecessor's original");
    std::fs::rename(held, path).unwrap();

    let local = OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    local
        .analyze(LocalCaptureByIdRequest {
            connection,
            connection_id: route.id,
            generation: None,
            observation_id: &fixture.manifest.capture.observation_id,
            operation: operation.handle(),
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
        })
        .await
        .unwrap();

    let unbound = LocalCaptureFixture::source_acquisition_on(connection, SourceAcquisitionCase::Complete, None).await;
    let unbound_reader = OutboxCaptureReader::delivery(
        unbound.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let refusal = unbound_reader
        .analyze(LocalCaptureRequest {
            observation_id: &unbound.manifest.capture.observation_id,
            ..request(grant.local_capture_route())
        })
        .await
        .unwrap_err();
    assert_eq!(refusal.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn issued_capture_lookup_cannot_use_another_rows_observation_even_while_reads_wait() {
    use culprit_native_collector::collector::analytical::test_support::SourceAcquisitionCase;
    let home = tempfile::tempdir().unwrap();
    let workspace = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    for name in ["first", "second"] {
        workspace
            .connections()
            .add(crate::NewConnection {
                name: name.into(),
                input: "mssql://reader@fixture.example.test/orders".into(),
                auth: Some(culprit_model::AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
    }
    let first = workspace.agent_read("first").unwrap();
    let second = workspace.agent_read("second").unwrap();
    let route = second.local_capture_route();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        "second",
        SourceAcquisitionCase::Complete,
        Some(CaptureRoute { id: route.id, generation: route.generation }),
    )
    .await;
    let mut reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let projections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reached = projections.clone();
    reader.projection_boundary = Some(Arc::new(move || {
        reached.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }));
    let operation = OperationGuard::new(Duration::from_secs(60)).unwrap();
    let id = &fixture.manifest.capture.observation_id;
    let held = reader.readers.try_acquire().unwrap();
    let result = reader
        .analyze_authorized(first.local_capture_request(
            id,
            LocalCaptureAnalysisKind::SourceOverhead,
            operation.handle(),
        ))
        .await;
    assert!(capture_scope_denied(&result.unwrap_err()));
    assert_eq!(projections.load(std::sync::atomic::Ordering::SeqCst), 0);
    drop(held);
    assert!(
        reader
            .analyze_authorized(second.local_capture_request(
                id,
                LocalCaptureAnalysisKind::SourceOverhead,
                operation.handle()
            ))
            .await
            .is_ok()
    );
    assert_eq!(projections.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reassigned_journal_does_not_make_another_rows_sealed_capture_wait_for_a_reader() {
    use culprit_native_collector::collector::analytical::test_support::SourceAcquisitionCase;
    let home = tempfile::tempdir().unwrap();
    let workspace = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    for name in ["original", "substitute"] {
        workspace
            .connections()
            .add(crate::NewConnection {
                name: name.into(),
                input: "mssql://reader@fixture.example.test/orders".into(),
                auth: Some(culprit_model::AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
    }
    let original = workspace.agent_read("original").unwrap();
    let substitute = workspace.agent_read("substitute").unwrap();
    let route = original.local_capture_route();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        "original",
        SourceAcquisitionCase::Complete,
        Some(CaptureRoute { id: route.id, generation: route.generation }),
    )
    .await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let id = &fixture.manifest.capture.observation_id;
    let kind = LocalCaptureAnalysisKind::SourceOverhead;
    assert!(reader.analyze_authorized(original.local_capture_request(id, kind, guard.handle())).await.is_ok());

    let route = substitute.local_capture_route();
    let journal = rusqlite::Connection::open(fixture.directory.join("journal.sqlite3")).unwrap();
    journal
        .execute(
            "UPDATE captures SET saved_id=?1,saved_generation=?2 WHERE observation_id=?3",
            [route.id, route.generation, id],
        )
        .unwrap();
    let _occupied = reader.readers.try_acquire().unwrap();
    let denied = tokio::time::timeout(
        Duration::from_secs(5),
        reader.analyze_authorized(substitute.local_capture_request(id, kind, guard.handle())),
    )
    .await
    .expect("denied capture must not enter the reader queue")
    .unwrap_err();
    assert!(capture_scope_denied(&denied));
}

#[tokio::test]
async fn an_observed_revocation_survives_restoring_the_capture_owners_files() {
    use culprit_native_collector::collector::analytical::test_support::SourceAcquisitionCase;
    let home = tempfile::tempdir().unwrap();
    let workspace = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let name = "capture-owner";
    workspace
        .connections()
        .add(crate::NewConnection {
            name: name.into(),
            input: "mssql://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let held = workspace.agent_read(name).unwrap();
    let route = held.local_capture_route();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        name,
        SourceAcquisitionCase::Complete,
        Some(CaptureRoute { id: route.id, generation: route.generation }),
    )
    .await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let observation = fixture.manifest.capture.observation_id.as_str();
    let analyze = || {
        reader.analyze_authorized(held.local_capture_request(
            observation,
            LocalCaptureAnalysisKind::SourceOverhead,
            guard.handle(),
        ))
    };
    assert!(analyze().await.is_ok());

    let declaration = workspace.paths().connections_file();
    let authority = declaration.with_extension("generations.json");
    let before = std::fs::read(&declaration).unwrap();
    let generations = std::fs::read(&authority).unwrap();
    workspace.set_agent_access(name, crate::AgentAccess::Off).unwrap();
    assert!(capture_scope_denied(&analyze().await.unwrap_err()));
    std::fs::write(declaration, before).unwrap();
    std::fs::write(authority, generations).unwrap();

    assert!(capture_scope_denied(&analyze().await.unwrap_err()));
    let fresh = workspace.agent_read(name).unwrap();
    assert_ne!(fresh.local_capture_route().generation, route.generation);
}

#[tokio::test]
async fn outbox_capture_reader_enforces_roster_and_route_engine_equality_across_all_nine_read_plans() {
    // Cover every one of the 9 `LocalCaptureReadPlan` arms plus MSSQL/Catalog/WaitCounters variants.
    let kinds = [
        LocalCaptureAnalysisKind::IncidentHistory,
        LocalCaptureAnalysisKind::SourceOverhead,
        crate::capture_fixtures::own_reports::managed_instance_resources::ANALYSIS,
        LocalCaptureAnalysisKind::Replication,
        PAGE_SERVER_READS,
        RUNTIME_FRAGMENTS,
        QUERY_WAIT_FRAGMENTS,
        LocalCaptureAnalysisKind::WaitCounters,
        LocalCaptureAnalysisKind::CatalogObjects,
        crate::capture_fixtures::own_reports::memory_clerks::ANALYSIS,
        LocalCaptureAnalysisKind::SessionCensus,
        LocalCaptureAnalysisKind::Blocking,
    ];
    let mut covered_plans = std::collections::HashSet::new();
    for kind in kinds {
        covered_plans.insert(std::mem::discriminant(&kind.read_plan()));
    }
    assert_eq!(covered_plans.len(), 9, "test must cover all 9 LocalCaptureReadPlan variants");

    let full_roster = Arc::new(culprit_portable_roster::builtin_roster());
    for kind in kinds {
        let mut fixture = settlement::fixture(kind).await;
        let actual_engine =
            fixture.manifest.description.as_ref().expect("complete fixture carries source description").target.engine();
        let other_engine = if actual_engine == culprit_portable_roster::engine_ids::POSTGRES {
            culprit_portable_roster::engine_ids::MSSQL
        } else {
            culprit_portable_roster::engine_ids::POSTGRES
        };
        let subset_roster =
            Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&other_engine)).unwrap());
        let id = fixture.manifest.capture.observation_id.as_str();
        let delivery = fixture.outbox.as_ref().unwrap().delivery();
        let reader = OutboxCaptureReader::delivery(delivery.clone(), Default::default(), full_roster.clone()).unwrap();

        assert_scoped_admission(&reader, id, kind, &actual_engine, &other_engine).await;

        // The reader's roster is independent of the owner admitted by a route.
        let restricted =
            OutboxCaptureReader::delivery(delivery.clone(), Default::default(), subset_roster.clone()).unwrap();
        let guard = OperationGuard::new(restricted.timeout()).unwrap();
        let denied_scoped = restricted
            .analyze(LocalCaptureRequest {
                route: Some(fixture_route("local-evidence")),
                connection: "local-evidence",
                observation_id: id,
                analysis: kind,
                operation: guard.handle(),
            })
            .await;
        assert!(
            denied_scoped.is_err(),
            "OutboxCaptureReader::analyze must refuse {kind:?} ({actual_engine}) when excluded from roster"
        );

        let restricted_local = OutboxLocalCaptureReader::delivery(delivery, Default::default(), subset_roster).unwrap();
        let guard = OperationGuard::new(restricted_local.timeout()).unwrap();
        let denied_by_id = restricted_local
            .analyze(LocalCaptureByIdRequest {
                connection: "local-evidence",
                connection_id: "local-evidence",
                generation: None,
                observation_id: id,
                analysis: kind,
                operation: guard.handle(),
            })
            .await;
        assert!(
            denied_by_id.is_err(),
            "OutboxLocalCaptureReader::analyze must refuse {kind:?} ({actual_engine}) when excluded from roster"
        );

        drop((reader, restricted, restricted_local));
        drop(fixture.outbox.take());
        let directory =
            OutboxCaptureReader::directory(fixture.directory.clone(), Default::default(), full_roster.clone()).unwrap();
        assert_scoped_admission(&directory, id, kind, &actual_engine, &other_engine).await;
    }
}

async fn assert_scoped_admission(
    reader: &OutboxCaptureReader,
    id: &str,
    kind: LocalCaptureAnalysisKind,
    actual_engine: &culprit_model::EngineId,
    other_engine: &culprit_model::EngineId,
) {
    let excluded = Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(other_engine)).unwrap());
    for (roster, engine, allowed) in [
        (reader.roster.clone(), actual_engine, true),
        (reader.roster.clone(), other_engine, false),
        (excluded, actual_engine, false),
    ] {
        let guard = OperationGuard::new(reader.timeout()).unwrap();
        let result = reader
            .analyze_authorized(AuthorizedLocalCaptureRequest {
                authority: CaptureReadAuthority {
                    alias: "local-evidence".into(),
                    id: "local-evidence".into(),
                    generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION
                        .into(),
                    check: Arc::new(|| Ok(())),
                    roster,
                    engine: engine.clone(),
                },
                observation_id: id,
                analysis: kind,
                operation: guard.handle(),
            })
            .await;
        assert_eq!(result.is_ok(), allowed, "{kind:?} for {actual_engine} via {engine} returned {result:?}");
    }
}

#[tokio::test]
async fn default_analyze_authorized_and_workspace_analyze_local_capture_enforce_roster_and_engine_admission() {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    // Custom reader relying on `LocalCaptureReader::analyze_authorized`'s default implementation.
    struct DefaultAuthorizedReader {
        calls: AtomicUsize,
        next: Mutex<Option<LocalCapturedAnalysis>>,
    }
    impl LocalCaptureReader for DefaultAuthorizedReader {
        fn timeout(&self) -> Duration {
            Duration::from_secs(5)
        }
        fn analyze<'a>(&'a self, _: LocalCaptureRequest<'a>) -> LocalCaptureTask<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let value = self.next.lock().unwrap().take();
            Box::pin(async move { value.ok_or_else(|| DeliveryProblem::Integrity.error()) })
        }
    }

    let full_roster = Arc::new(culprit_portable_roster::builtin_roster());
    // Variants whose `captured_engine()` previously returned `None` (R41-H8) plus Complete SourceOverhead.
    let kinds = [
        LocalCaptureAnalysisKind::WaitCounters,
        PAGE_SERVER_READS,
        LocalCaptureAnalysisKind::IncidentHistory,
        QUERY_WAIT_FRAGMENTS,
        RUNTIME_FRAGMENTS,
        LocalCaptureAnalysisKind::CatalogObjects,
        LocalCaptureAnalysisKind::Blocking,
        LocalCaptureAnalysisKind::SessionCensus,
        LocalCaptureAnalysisKind::Replication,
        LocalCaptureAnalysisKind::SourceOverhead,
    ];

    for kind in kinds {
        let fixture = settlement::fixture(kind).await;
        let actual_engine =
            fixture.manifest.description.as_ref().expect("complete fixture carries description").target.engine();
        let other_engine = if actual_engine == culprit_portable_roster::engine_ids::POSTGRES {
            culprit_portable_roster::engine_ids::MSSQL
        } else {
            culprit_portable_roster::engine_ids::POSTGRES
        };
        let subset_roster =
            Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&other_engine)).unwrap());
        let outbox_reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            Default::default(),
            full_roster.clone(),
        )
        .unwrap();
        let read_once = || async {
            let guard = OperationGuard::new(outbox_reader.timeout()).unwrap();
            outbox_reader
                .analyze(LocalCaptureRequest {
                    route: Some(fixture_route("local-evidence")),
                    connection: "local-evidence",
                    observation_id: &fixture.manifest.capture.observation_id,
                    analysis: kind,
                    operation: guard.handle(),
                })
                .await
                .unwrap()
        };

        // 1. Default `analyze_authorized` must refuse mismatched route engine.
        let custom = DefaultAuthorizedReader { calls: AtomicUsize::new(0), next: Mutex::new(Some(read_once().await)) };
        let guard = OperationGuard::new(custom.timeout()).unwrap();
        let mismatched = custom
            .analyze_authorized(AuthorizedLocalCaptureRequest {
                authority: CaptureReadAuthority {
                    alias: "local-evidence".into(),
                    id: "local-evidence".into(),
                    generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION
                        .into(),
                    check: Arc::new(|| Ok(())),
                    roster: full_roster.clone(),
                    engine: other_engine.clone(),
                },
                observation_id: &fixture.manifest.capture.observation_id,
                analysis: kind,
                operation: guard.handle(),
            })
            .await;
        assert!(
            mismatched.is_err(),
            "default analyze_authorized must refuse mismatched route engine {other_engine} for {kind:?} ({actual_engine})"
        );

        // 2. Default `analyze_authorized` must refuse unadmitted route engine before calling `analyze`.
        let custom = DefaultAuthorizedReader { calls: AtomicUsize::new(0), next: Mutex::new(Some(read_once().await)) };
        let guard = OperationGuard::new(custom.timeout()).unwrap();
        let unadmitted = custom
            .analyze_authorized(AuthorizedLocalCaptureRequest {
                authority: CaptureReadAuthority {
                    alias: "local-evidence".into(),
                    id: "local-evidence".into(),
                    generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION
                        .into(),
                    check: Arc::new(|| Ok(())),
                    roster: subset_roster.clone(),
                    engine: actual_engine.clone(),
                },
                observation_id: &fixture.manifest.capture.observation_id,
                analysis: kind,
                operation: guard.handle(),
            })
            .await;
        assert!(
            unadmitted.is_err(),
            "default analyze_authorized must refuse unadmitted route engine {actual_engine} for {kind:?}"
        );
        assert_eq!(custom.calls.load(Ordering::SeqCst), 0, "reader must not be invoked for unadmitted engine");

        // 3. `Workspace::analyze_local_capture` must refuse mismatched engine on saved connection.
        let home = tempfile::tempdir().unwrap();
        let ws = crate::Workspace::open_in(home.path(), full_roster.clone());
        let other_input = if other_engine == culprit_portable_roster::engine_ids::POSTGRES {
            "postgres://reader@fixture.example.test/orders"
        } else {
            "mssql://reader@fixture.example.test/orders"
        };
        ws.connections()
            .add(crate::NewConnection {
                name: "other-conn".into(),
                input: other_input.into(),
                auth: Some(culprit_model::AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        let custom = DefaultAuthorizedReader { calls: AtomicUsize::new(0), next: Mutex::new(Some(read_once().await)) };
        let guard = OperationGuard::new(custom.timeout()).unwrap();
        let connections = ws.connections();
        let other_conn = connections.select("other-conn").unwrap();
        let err = ws
            .analyze_local_capture(
                &other_conn,
                &custom,
                LocalCaptureRequest {
                    connection: "other-conn",
                    route: None,
                    observation_id: &fixture.manifest.capture.observation_id,
                    analysis: kind,
                    operation: guard.handle(),
                },
            )
            .await;
        assert!(
            err.is_err(),
            "Workspace::analyze_local_capture must refuse {kind:?} ({actual_engine}) on {other_engine} connection"
        );
    }

    // 4. `Workspace::analyze_local_capture` must refuse before invoking reader when connection's engine is excluded.
    let home = tempfile::tempdir().unwrap();
    let ws_full = crate::Workspace::open_in(home.path(), full_roster.clone());
    ws_full
        .connections()
        .add(crate::NewConnection {
            name: "mssql-conn".into(),
            input: "mssql://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let pg_only =
        Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap());
    let ws_pg_only = crate::Workspace::open_in(home.path(), pg_only);
    let custom = DefaultAuthorizedReader { calls: AtomicUsize::new(0), next: Mutex::new(None) };
    let guard = OperationGuard::new(custom.timeout()).unwrap();
    let connections = ws_pg_only.connections();
    let mssql_conn = connections.select("mssql-conn").unwrap();
    let err = ws_pg_only
        .analyze_local_capture(
            &mssql_conn,
            &custom,
            LocalCaptureRequest {
                connection: "mssql-conn",
                route: None,
                observation_id: &"a".repeat(32),
                analysis: LocalCaptureAnalysisKind::SourceOverhead,
                operation: guard.handle(),
            },
        )
        .await;
    assert!(
        err.is_err(),
        "Workspace::analyze_local_capture must refuse connection whose engine is excluded from roster"
    );
    assert_eq!(
        custom.calls.load(Ordering::SeqCst),
        0,
        "reader must not be invoked when saved connection engine is unadmitted"
    );
}
