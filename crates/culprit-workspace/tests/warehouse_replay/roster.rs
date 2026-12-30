use super::*;
use crate::capture_fixtures::ReadOnlyFixture;
use culprit_core::evidence::ObjectRecoveryReader;
use culprit_core::evidence::RangeManifest;
use culprit_core::{telemetry::*, *};
use culprit_evidence::analytical::ProjectionCatalog;
use culprit_evidence::analytical::evidence::FleetResourceQuery;
use culprit_evidence::analytical::evidence::IncidentDiscoveryRequest;
use culprit_evidence::analytical::evidence::PublishedResourceQuery;
use culprit_evidence::analytical::evidence::WindowPartsQuery;
use culprit_evidence::analytical::read_store::AnalyticalReadPage;
use culprit_evidence::analytical::read_store::AnalyticalReadStore;
use culprit_evidence::analytical::test_support::read_only::ReadOnlyStore;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_model::derived_diagnosis::CollectedAnalysisLimit;
use culprit_model::plan::digest;
use culprit_model::{
    EngineId,
    derived_diagnosis::DerivedInputRole,
    error::{ErrorDetail, Result},
    error_detail::{CollectionStop, DeliveryProblem},
    identity::SessionLifecycle,
    plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION},
    t,
};
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_protocol::{
    ActivityWaitOwner, CollectionTarget, DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS, DefinitionContentKind,
    DiagnosticCaptureRef, PublishedResourceRequest, PublishedResourceWindow, TelemetryStream, WarehouseArtifactQuery,
    WarehouseArtifactText, WarehouseArtifactTextRead, WarehouseWindowQuery, WarehouseWindowView, WindowNativeClock,
};
use serde_json::{Map, Value};

const SHOWPLAN: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM orders"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1"><TableScan><Object Schema="[dbo]" Table="[orders]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
// XML redaction preserves this document, but a Showplan statement with no operator cannot produce a plan.
const MALFORMED_SHOWPLAN: &str = "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan /></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>";

struct PublishedFixture {
    originals: Arc<ReadOnlyStore>,
    publication: Vec<Vec<Value>>,
}

#[async_trait::async_trait]
impl AnalyticalReadStore for PublishedFixture {
    fn destination(&self) -> &str {
        self.originals.destination()
    }
    fn catalog(&self) -> Arc<dyn ProjectionCatalog> {
        self.originals.catalog()
    }
    fn logical_values(&self, stream: TelemetryStream, row: &[Value]) -> Result<Map<String, Value>> {
        self.originals.logical_values(stream, row)
    }
    async fn audit_membership(&self, range: &dyn RangeProof, limit: usize) -> Result<usize> {
        self.originals.audit_membership(range, limit).await
    }
    async fn rows(
        &self,
        range: &dyn RangeProof,
        batch: &str,
        after: usize,
        until: usize,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.originals.rows(range, batch, after, until, limit).await
    }
    async fn publication_rows(&self, range: &dyn RangeProof, limit: usize) -> Result<AnalyticalReadPage> {
        self.originals.publication_rows(range, limit).await
    }
    async fn resource_candidates(
        &self,
        contract: &Contract,
        query: &PublishedResourceQuery,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        query.validate(contract)?;
        assert!(query.selection.after.is_none());
        let catalog = self.originals.catalog();
        let is_asked_for =
            |row: &&Vec<Value>| query.content.accepts_publication(&catalog.publication().logical_values(row).unwrap());
        let rows: Vec<_> = self.publication.iter().filter(is_asked_for).cloned().collect();
        Ok(AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
    async fn window_analyses(
        &self,
        contract: &Contract,
        query: &PublishedResourceQuery,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.originals.window_analyses(contract, query, limit).await
    }
    async fn fleet_candidates(
        &self,
        contract: &Contract,
        query: &FleetResourceQuery,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.originals.fleet_candidates(contract, query, limit).await
    }
    async fn window_arrival(
        &self,
        contract: &Contract,
        query: &PublishedResourceQuery,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.originals.window_arrival(contract, query, limit).await
    }
    async fn window_parts(
        &self,
        contract: &Contract,
        query: &WindowPartsQuery,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.originals.window_parts(contract, query, limit).await
    }
    async fn incident_candidates(
        &self,
        _: &Contract,
        _: &IncidentDiscoveryRequest,
        _: usize,
    ) -> Result<AnalyticalReadPage> {
        Ok(AnalyticalReadPage { rows: vec![], response_bytes: 2 })
    }
}

async fn archive(engine: EngineId, plan_text: Option<&str>) -> (EvidenceService, RangeManifest) {
    use crate::capture_fixtures::window as window_fixture;
    let (mut source, mut records) = window_fixture::case(6, Some("orders-generation"));
    let CollectionTarget::Database(database) = &mut source.target else { panic!("expected database target") };
    database.engine = engine.clone();
    if let Some(text) = plan_text {
        for row in &mut records {
            if let TelemetryRecord::PlanDefinition(plan) = row {
                plan.plan = DefinitionPayload::Available {
                    text: text.into(),
                    sha256: culprit_model::Digest::sha256(text.as_bytes()),
                    redaction_version: REDACTION_VERSION,
                    recompile_on_execution: None,
                    is_cut: false,
                };
            }
        }
        window_fixture::rebind(&source, &mut records);
    }
    service_for(ReadOnlyFixture::capture(source, records).await).await
}

async fn service_for(fixture: ReadOnlyFixture) -> (EvidenceService, RangeManifest) {
    let recovery = ObjectRecoveryReader::open(fixture.transport(), fixture.contract.clone()).await.unwrap();
    let range = culprit_evidence::delivery::recovery::reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let publication = fixture.store.publication_rows(&range, usize::MAX).await.unwrap().rows;
    let store = Arc::new(PublishedFixture { originals: fixture.store.clone(), publication });
    let transport = fixture.transport();
    let service = EvidenceService::from_test_reader(
        Arc::new(culprit_portable_roster::builtin_roster()),
        fixture.contract,
        transport.clone(),
        EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(transport))),
    );
    (service, fixture.manifest)
}

async fn queries(
    service: &EvidenceService,
    manifest: &RangeManifest,
) -> (WarehouseArtifactQuery, WarehouseWindowQuery, culprit_core::evidence::EvidenceCapture) {
    use crate::capture_fixtures::window as window_fixture;
    let token = CancellationToken::new();
    let window = window_fixture::window(6, 7);
    let material =
        service.resources(&PublishedResourceRequest::default(), EvidenceReadBudget::default(), &token).await.unwrap();
    let resource = material.resources[0].selector.clone();
    let capture = service
        .read(
            &EvidenceRequest {
                range_id: manifest.range_id.clone(),
                families: vec![
                    EvidenceFamily::QueryDefinitions,
                    EvidenceFamily::PlanDefinitions,
                    EvidenceFamily::QueryRuntime,
                    EvidenceFamily::QueryWaits,
                ],
                budget: EvidenceReadBudget::default(),
            },
            &token,
        )
        .await
        .unwrap();
    let row =
        capture.records().iter().find(|row| matches!(row.row().record, TelemetryRecord::PlanDefinition(_))).unwrap();
    (
        WarehouseArtifactQuery {
            resource: resource.clone(),
            references: vec![culprit_evidence::original_projection::references::from_record(&capture, row).unwrap()],
            full_payloads: true,
            text: WarehouseArtifactTextRead::Complete,
            expected_sql_sha256: None,
        },
        WarehouseWindowQuery {
            resource,
            window,
            as_of: "2020-01-02T00:00:00Z".into(),
            view: WarehouseWindowView::CompatibleWorkload,
            page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
            after: None,
        },
        capture,
    )
}

async fn assert_sqlite_refuses(text: &str, unavailable: bool) {
    let (mut service, manifest) = archive(culprit_portable_roster::engine_ids::MSSQL, Some(text)).await;
    let (artifact, window, _) = queries(&service, &manifest).await;
    window.validate().unwrap();
    let cancellation = CancellationToken::new();
    let report =
        service.artifacts(&artifact, EvidenceService::artifact_budget(&artifact), &cancellation).await.unwrap();
    let plan_artifact = &report.records[0].artifacts[0];
    assert_eq!(plan_artifact.kind, DefinitionContentKind::Plan);
    assert_eq!(plan_artifact.plan.is_none(), unavailable);
    assert_eq!(
        plan_artifact.limitations,
        if unavailable { vec![t!("artifact.reader.plan_unavailable")] } else { vec![] },
        "{:?}",
        plan_artifact.payload
    );
    let report = service.window(&window, EvidenceReadBudget::default(), &cancellation).await.unwrap();
    let WindowWorkload::Evaluated { analysis } = report.workload else { panic!("expected compatible workload") };
    assert!(!analysis.sections.is_empty());
    assert_eq!(
        analysis.sections.iter().any(|section| section
            .analysis
            .limitations
            .iter()
            .any(|limit| { limit.reason == CollectedAnalysisLimit::PlanUnavailable })),
        unavailable
    );

    service.set_test_roster(Arc::new(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ));
    let expected = service.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
    let artifact =
        service.artifacts(&artifact, EvidenceService::artifact_budget(&artifact), &cancellation).await.unwrap_err();
    let window = service.window(&window, EvidenceReadBudget::default(), &cancellation).await.unwrap_err();
    for error in [artifact, window] {
        assert_eq!(error.code, expected.code);
        assert_eq!(error.message, expected.message);
        assert_eq!(error.hint, expected.hint);
    }
}

#[tokio::test]
async fn excluded_sql_server_plan_is_refused_by_both_readers() {
    assert_sqlite_refuses(SHOWPLAN, false).await;
}

#[tokio::test]
async fn malformed_excluded_plan_is_refused_before_it_can_become_a_limitation() {
    let detection_roster = culprit_portable_roster::builtin_roster();
    let scope = culprit_core::analysis::plan_presentation::scope(&detection_roster);
    let detection = culprit_plans::detect_in(MALFORMED_SHOWPLAN, culprit_plans::PlanSource::Detect, true, scope);
    assert_eq!(detection.unwrap().unwrap().tag, "showplan-xml");
    assert!(fixture_native_plan(MALFORMED_SHOWPLAN, culprit_portable_roster::engine_ids::MSSQL).is_err());
    assert_sqlite_refuses(MALFORMED_SHOWPLAN, true).await;
}

#[tokio::test]
async fn foreign_plan_format_is_unavailable_without_admitting_the_format_owner() {
    let mysql = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;
    let malformed = r#"{"query_block":null}"#;
    for text in [mysql, malformed] {
        let (mut service, manifest) = archive(culprit_portable_roster::engine_ids::POSTGRES, Some(text)).await;
        let (artifact, window, _) = queries(&service, &manifest).await;
        let cancellation = CancellationToken::new();
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
        ] {
            service.set_test_roster(Arc::new(roster));
            let report =
                service.artifacts(&artifact, EvidenceService::artifact_budget(&artifact), &cancellation).await.unwrap();
            let field = &report.records[0].artifacts[0];
            assert_eq!(field.kind, DefinitionContentKind::Plan);
            assert!(matches!(
                field.payload,
                WarehouseArtifactText::Complete { payload: DefinitionPayload::Available { .. } }
            ));
            assert!(field.plan.is_none());
            assert_eq!(field.limitations, [t!("artifact.reader.plan_unavailable")]);

            let report = service.window(&window, EvidenceReadBudget::default(), &cancellation).await.unwrap();
            let WindowWorkload::Evaluated { analysis } = report.workload else {
                panic!("expected compatible workload");
            };
            assert!(analysis.sections.iter().any(|section| {
                section.analysis.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::PlanUnavailable)
            }));
        }
    }
}

#[tokio::test]
async fn selected_sql_artifacts_require_the_original_owner_in_all_views() {
    let (mut service, manifest) = archive(culprit_portable_roster::engine_ids::MSSQL, Some(SHOWPLAN)).await;
    let (mut artifact, _, capture) = queries(&service, &manifest).await;
    let query =
        capture.records().iter().find(|row| matches!(row.row().record, TelemetryRecord::QueryDefinition(_))).unwrap();
    artifact.references =
        vec![culprit_evidence::original_projection::references::from_record(&capture, query).unwrap()];
    artifact.text = WarehouseArtifactTextRead::Inventory { chunk_chars: 8 };
    let token = CancellationToken::new();
    let budget = EvidenceService::artifact_budget(&artifact);
    let inventory = service.artifacts(&artifact, budget, &token).await.unwrap();
    let WarehouseArtifactText::Metadata { next: Some(cursor), .. } = &inventory.records[0].artifacts[0].payload else {
        panic!("expected SQL cursor");
    };
    let chunk = WarehouseArtifactTextRead::Chunk { cursor: cursor.clone() };
    let mut invalid_cursor = cursor.clone();
    invalid_cursor.binding = digest(b"mismatched cursor");
    service.set_test_roster(Arc::new(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ));
    let expected = service.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
    for text in [artifact.text.clone(), chunk, WarehouseArtifactTextRead::Complete] {
        artifact.text = text;
        let error = service.artifacts(&artifact, budget, &token).await.unwrap_err();
        assert_eq!(error.message, expected.message);
        assert_eq!(error.hint, expected.hint);
    }
    artifact.text = WarehouseArtifactTextRead::Chunk { cursor: invalid_cursor };
    let error = service.artifacts(&artifact, budget, &token).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
}

#[tokio::test]
async fn unavailable_plan_still_requires_the_authenticated_owner_of_its_record() {
    use crate::capture_fixtures::window as window_fixture;
    let (mut source, mut records) = window_fixture::case(6, Some("orders-generation"));
    let CollectionTarget::Database(database) = &mut source.target else { panic!("expected database target") };
    database.engine = culprit_portable_roster::engine_ids::MSSQL;
    for row in &mut records {
        if let TelemetryRecord::PlanDefinition(plan) = row {
            plan.plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        }
    }
    window_fixture::rebind(&source, &mut records);
    let (mut service, manifest) = service_for(ReadOnlyFixture::capture(source, records).await).await;
    let (artifact, _, _) = queries(&service, &manifest).await;
    let token = CancellationToken::new();
    let budget = EvidenceService::artifact_budget(&artifact);
    let report = service.artifacts(&artifact, budget, &token).await.unwrap();
    let field = &report.records[0].artifacts[0];
    assert!(matches!(
        field.payload,
        WarehouseArtifactText::Complete {
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
        }
    ));
    assert!(field.plan.is_none());
    assert!(field.limitations.is_empty());
    service.set_test_roster(Arc::new(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ));
    let expected = service.roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err();
    let refusal = service.artifacts(&artifact, budget, &token).await.unwrap_err();
    assert_eq!(refusal.message, expected.message);
    assert_eq!(refusal.hint, expected.hint);
}

#[tokio::test]
async fn published_only_window_admits_the_authenticated_analysis_owner() {
    let (source, records) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_evidence_cases().remove(0);
    let engine = source.target.engine();
    let (mut service, _) = service_for(ReadOnlyFixture::capture(source, records).await).await;
    let token = CancellationToken::new();
    let budget = EvidenceReadBudget::default();
    let material = service.resources(&PublishedResourceRequest::default(), budget, &token).await.unwrap();
    let query = WarehouseWindowQuery {
        resource: material.resources[0].selector.clone(),
        window: PublishedResourceWindow { from: "2020-01-01T00:00:00Z".into(), until: "2020-01-02T00:00:00Z".into() },
        as_of: "2030-01-01T00:00:00Z".into(),
        view: WarehouseWindowView::PublishedAnswers,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
        after: None,
    };
    let report = service.window(&query, budget, &token).await.unwrap();
    assert!(!report.published[0].findings.is_empty());
    assert!(matches!(report.workload, WindowWorkload::NotRequested));
    service.set_test_roster(Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap()));
    let expected = service.roster().require(&engine).unwrap_err();
    let error = service.window(&query, budget, &token).await.unwrap_err();
    assert_eq!(error.message, expected.message);
    assert_eq!(error.hint, expected.hint);
}

#[tokio::test]
async fn compatible_window_refuses_a_foreign_blocker_before_reporting_activity_counts() {
    for foreign in [false, true] {
        let (source, mut rows) = crate::capture_fixtures::blocking::blocking_evidence_with_backend_context();
        if foreign {
            let [TelemetryRecord::Activity(waiter), TelemetryRecord::Activity(blocker)] = rows.as_mut_slice() else {
                panic!()
            };
            blocker.key.session.generation = "419".into();
            let request = blocker.key.request.as_mut().unwrap();
            request.id = "1".into();
            request.generation = "1".into();
            waiter.wait.as_mut().unwrap().owners = vec![ActivityWaitOwner::Session {
                id: blocker.key.session.id.clone(),
                generation: Some(blocker.key.session.generation.clone()),
            }];
            blocker.session_context = Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::Running,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(SessionNativeContext::Mysql(MysqlSessionContext {
                    default_database: Some("orders".into()),
                    request_schema: Some("orders".into()),
                    thread_type: None,
                    thread_name: None,
                    last_statement_ms: None,
                    unseen_owners: Default::default(),
                    unnamed_waiters: None,
                    waiters: None,
                }))),
            }));
        }
        let frame = rows
            .iter()
            .map(|row| match row {
                TelemetryRecord::Activity(observation) => ActivityFrameRow { observation, reference: None },
                _ => panic!("expected activity"),
            })
            .collect::<Vec<_>>();
        if foreign {
            let full = culprit_portable_roster::builtin_roster();
            let narrow =
                culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
            for roster in [&full, &narrow] {
                let error = culprit_core::analysis::focused_blocking::explain_in_roster(&source, &frame, true, roster)
                    .unwrap_err();
                assert_eq!(error.code, CollectionStop::InvalidPage.error().code);
                assert_eq!(error.detail, CollectionStop::InvalidPage.error().detail);
            }
        } else {
            let roster =
                culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
            let error = culprit_core::analysis::focused_blocking::explain_in_roster(&source, &frame, true, &roster)
                .unwrap_err();
            assert_eq!(
                serde_json::to_value(error).unwrap(),
                serde_json::to_value(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap_err())
                    .unwrap()
            );
        }
        let fixture = if foreign {
            ReadOnlyFixture::capture_for_foreign_owner_refusal_at(
                source,
                rows,
                770_001,
                "2020-01-01T12:00:00Z",
                "2020-01-01T12:00:01Z",
            )
            .await
        } else {
            ReadOnlyFixture::capture(source, rows).await
        };
        let (mut service, manifest) = service_for(fixture).await;
        let token = CancellationToken::new();
        let budget = EvidenceReadBudget::default();
        let resources = service.resources(&PublishedResourceRequest::default(), budget, &token).await.unwrap();
        let request = WarehouseWindowQuery {
            resource: resources.resources[0].selector.clone(),
            window: PublishedResourceWindow {
                from: "2020-01-01T00:00:00Z".into(),
                until: "2020-01-02T00:00:00Z".into(),
            },
            as_of: "2020-01-02T00:00:00Z".into(),
            view: WarehouseWindowView::CompatibleWorkload,
            page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
            after: None,
        };
        let expected_blocking = if foreign {
            None
        } else {
            let capture = service
                .read(
                    &EvidenceRequest {
                        range_id: manifest.range_id,
                        families: vec![EvidenceFamily::ActivityObservations],
                        budget,
                    },
                    &token,
                )
                .await
                .unwrap();
            let saved =
                culprit_core::retained_synthesis::collected_resources::blocking_in(&capture, service.roster()).unwrap();
            assert_eq!(saved.report.relationships.len(), 1);
            Some(serde_json::to_vec(saved.report.as_ref()).unwrap())
        };
        let full = service.window(&request, budget, &token).await;
        service.set_test_roster(Arc::new(
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
        ));
        let result = service.window(&request, budget, &token).await;
        if foreign {
            let narrow_error = result.unwrap_err();
            assert_eq!(narrow_error.detail, CollectionStop::InvalidPage.error().detail);
            assert_eq!(serde_json::to_value(narrow_error).unwrap(), serde_json::to_value(full.unwrap_err()).unwrap());
        } else {
            // Each answer says when it read the archive's root. Nothing else may differ.
            let [full, narrow] = [full, result].map(|report| {
                let mut report = report.unwrap();
                for work in [&mut report.archive_work, &mut report.incidents.archive_work] {
                    work.root.as_mut().unwrap().at.clear();
                }
                report
            });
            assert_eq!(serde_json::to_vec(&narrow).unwrap(), serde_json::to_vec(&full).unwrap());
            for report in [full, narrow] {
                let activity = report.telemetry.unwrap().activity;
                let [activity] = activity.as_slice() else { panic!("expected one activity capture") };
                assert_eq!(activity.active_sessions, 2);
                assert_eq!(activity.blocked_sessions, 1);
                assert_eq!(
                    serde_json::to_vec(activity.blocking.as_ref().unwrap()).unwrap(),
                    *expected_blocking.as_ref().unwrap()
                );
            }
        }
    }
}

#[tokio::test]
async fn publication_ancestry_is_admitted_before_native_clock_placement() {
    use crate::capture_fixtures::blocking::BlockingCase;
    let (parent, records) = crate::capture_fixtures::blocking::blocking_evidence(BlockingCase::Matched);
    let original =
        ReadOnlyFixture::capture_at(parent.clone(), records, 770_031, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z")
            .await;
    let (mut source, mut output) = crate::capture_fixtures::derived_diagnoses::empty_derived_diagnosis_output(false);
    let observation =
        output.description.inputs.iter_mut().find(|input| input.role == DerivedInputRole::Observation).unwrap();
    observation.capture = DiagnosticCaptureRef {
        capture: original.manifest.capture.clone(),
        manifest_sha256: original.manifest.capture_manifest_sha256.clone().into(),
        source_scope_id: parent.captured_range().unwrap().scope_id,
    };
    output.description.analysis_id = output.description.expected_analysis_id().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(output.description.clone()));
    let capture =
        original.append(source.clone(), vec![], 770_032, "2020-01-01T12:05:00Z", "2020-01-01T12:05:01Z").await;
    let (mut service, _) = service_for(capture).await;
    let (missing, _) = service_for(
        ReadOnlyFixture::capture_at(source, vec![], 770_032, "2020-01-01T12:05:00Z", "2020-01-01T12:05:01Z").await,
    )
    .await;
    let token = CancellationToken::new();
    let budget = EvidenceReadBudget::default();
    for view in [WarehouseWindowView::PublishedAnswers, WarehouseWindowView::CompatibleWorkload] {
        service.set_test_roster(Arc::new(culprit_portable_roster::builtin_roster()));
        let query = |resource| WarehouseWindowQuery {
            resource,
            window: PublishedResourceWindow {
                from: "2020-01-01T12:00:00Z".into(),
                until: "2020-01-01T13:00:00Z".into(),
            },
            as_of: "2020-01-01T13:00:00Z".into(),
            view,
            page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
            after: None,
        };
        let reports = service.resources(&PublishedResourceRequest::default(), budget, &token).await.unwrap();
        let request = query(reports.resources[0].selector.clone());
        let clock = service.first_preflight_clock_for_test(&request, budget, &token).await.unwrap();
        assert!(matches!(clock, WindowNativeClock::Unknown));
        let report = service.window(&request, budget, &token).await.unwrap();
        assert!(!matches!(report.published[0].native_clock, WindowNativeClock::Unknown));
        service.set_test_roster(Arc::new(
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap(),
        ));
        let expected = service.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap_err();
        let refusal = service.window(&request, budget, &token).await.unwrap_err();
        assert_eq!(serde_json::to_value(refusal).unwrap(), serde_json::to_value(expected).unwrap());

        let reports = missing.resources(&PublishedResourceRequest::default(), budget, &token).await.unwrap();
        let absent = missing.window(&query(reports.resources[0].selector.clone()), budget, &token).await.unwrap();
        assert!(matches!(absent.published[0].native_clock, WindowNativeClock::Unknown));
        assert!(!absent.published[0].read_complete);
    }
}

#[tokio::test]
async fn missing_positive_detail_is_refused_before_compatible_workload_admission() {
    let (mut service, _) = archive(culprit_portable_roster::engine_ids::MSSQL, Some(MALFORMED_SHOWPLAN)).await;
    let token = CancellationToken::new();
    let budget = EvidenceReadBudget { recovery_payloads: Some(Default::default()), ..Default::default() };
    let material = service.resources(&PublishedResourceRequest::default(), budget, &token).await.unwrap();
    let request = NamedWindowQuery {
        resource_name: &material.resources[0].database_name,
        window: &crate::capture_fixtures::window::window(6, 7),
        as_of: "2030-01-01T00:00:00Z",
        view: WarehouseWindowView::CompatibleWorkload,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
        after: None,
    };
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
    ] {
        service.set_test_roster(Arc::new(roster));
        let error = service.window_artifact_named(&request, 1, budget, &token).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    }
}

#[tokio::test]
async fn query_history_only_admits_the_measured_window_and_excludes_adjacent_hours() {
    let (service, manifest) = archive(culprit_portable_roster::engine_ids::MSSQL, Some(SHOWPLAN)).await;
    let (_, mut request, _) = queries(&service, &manifest).await;
    request.view = WarehouseWindowView::QueryHistory;
    let token = CancellationToken::new();
    let report = service.window(&request, EvidenceReadBudget::default(), &token).await.unwrap();
    assert_eq!(report.originals.len(), 1);
    assert!(report.telemetry.is_none());
    let WindowWorkload::Evaluated { analysis } = report.workload else { panic!() };
    assert!(!analysis.sections.is_empty());
    for (from, until) in [(5, 6), (7, 8)] {
        request.window = crate::capture_fixtures::window::window(from, until);
        let report = service.window(&request, EvidenceReadBudget::default(), &token).await.unwrap();
        assert!(report.originals.is_empty());
        let WindowWorkload::Evaluated { analysis } = report.workload else { panic!() };
        assert!(analysis.sections.is_empty());
    }
}

#[tokio::test]
async fn the_archive_reads_a_plan_and_a_window_as_the_direct_functions_do() {
    let (service, manifest) = archive(culprit_portable_roster::engine_ids::POSTGRES, None).await;
    let (artifact, window, capture) = queries(&service, &manifest).await;
    window.validate().unwrap();
    let cancellation = CancellationToken::new();
    let report =
        service.artifacts(&artifact, EvidenceService::artifact_budget(&artifact), &cancellation).await.unwrap();
    let mut direct = report.clone();
    let field = &mut direct.records[0].artifacts[0];
    let WarehouseArtifactText::Complete { payload: DefinitionPayload::Available { text, .. } } = &field.payload else {
        panic!("expected complete plan")
    };
    let mut direct_plan = fixture_native_plan(text, culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    direct_plan
        .edit_portable(|plan_fields| {
            plan_fields.raw = None;
            Ok(())
        })
        .unwrap();
    direct_plan.facts_mut().constants_redacted = true;
    field.plan = Some(Box::new(direct_plan));
    assert_eq!(serde_json::to_vec(&report).unwrap(), serde_json::to_vec(&direct).unwrap());

    let report = service.window(&window, EvidenceReadBudget::default(), &cancellation).await.unwrap();
    let mut direct = report.clone();
    let direct_analysis = culprit_core::retained_synthesis::collected_evidence::analyze_window_with_in(
        &[&capture],
        &window.window,
        service.pipeline(),
        service.roster(),
        &|| Ok(()),
    )
    .unwrap();
    assert!(!direct_analysis.sections.is_empty());
    direct.workload = WindowWorkload::Evaluated { analysis: Box::new(direct_analysis) };
    assert_eq!(serde_json::to_vec(&report).unwrap(), serde_json::to_vec(&direct).unwrap());
}

fn fixture_native_plan(
    text: &str,
    engine: culprit_model::EngineId,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    let roster = culprit_portable_roster::builtin_roster();
    culprit_plans::read_plan_in(
        text,
        culprit_plans::PlanSource::Retained(&(roster.require(&engine)?).id()),
        false,
        culprit_core::analysis::plan_presentation::scope(&roster),
        |_, _| {},
    )
    .map_err(culprit_plans::PlanReadError::into_error)
}
