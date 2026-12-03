use super::*;
use culprit_core::{collected_analysis::CollectedAnalysisLimit, telemetry::*, *};
use culprit_evidence::{
    analytical::{
        ProjectionCatalog,
        evidence::{IncidentDiscoveryRequest, PublishedResourceQuery},
        read_store::{AnalyticalReadPage, AnalyticalReadStore},
        test_support::{ReadOnlyFixture, ReadOnlyStore},
    },
    delivery::{evidence::RangeManifest, object_store::ObjectRecoveryReader, recovery::CommittedRange},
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
    async fn audit_membership(&self, range: &CommittedRange, limit: usize) -> Result<usize> {
        self.originals.audit_membership(range, limit).await
    }
    async fn rows(
        &self,
        range: &CommittedRange,
        batch: &str,
        after: usize,
        until: usize,
        limit: usize,
    ) -> Result<AnalyticalReadPage> {
        self.originals.rows(range, batch, after, until, limit).await
    }
    async fn publication_rows(&self, range: &CommittedRange, limit: usize) -> Result<AnalyticalReadPage> {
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
        Ok(AnalyticalReadPage {
            rows: self.publication.clone(),
            response_bytes: serde_json::to_vec(&self.publication).unwrap().len(),
        })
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

async fn archive(engine: Engine, plan_text: Option<&str>) -> (EvidenceService, RangeManifest) {
    use culprit_synthesis::collected_evidence::window_fixture;
    let (mut source, mut records) = window_fixture::case(6, Some("orders-generation"));
    let CollectionTarget::Database(database) = &mut source.target else { panic!("expected database target") };
    database.engine = engine;
    if let Some(text) = plan_text {
        for row in &mut records {
            if let TelemetryRecord::PlanDefinition(plan) = row {
                plan.plan = DefinitionPayload::Available {
                    text: text.into(),
                    sha256: digest(text.as_bytes()),
                    redaction_version: REDACTION_VERSION,
                };
            }
        }
        window_fixture::rebind(&source, &mut records);
    }
    let fixture = ReadOnlyFixture::capture(source, records).await;
    let recovery = ObjectRecoveryReader::open(fixture.transport(), fixture.contract.clone()).await.unwrap();
    let range = culprit_evidence::delivery::recovery::reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let publication = fixture.store.publication_rows(&range, usize::MAX).await.unwrap().rows;
    let store = Arc::new(PublishedFixture { originals: fixture.store.clone(), publication });
    let transport = fixture.transport();
    let service = EvidenceService {
        pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
        roster: Arc::new(builtin_roster()),
        recovery: transport.clone(),
        contract: fixture.contract,
        reader: EvidenceReader::new(store, Arc::new(ProjectionIndexes::new(transport))),
    };
    (service, fixture.manifest)
}

async fn queries(
    service: &EvidenceService,
    manifest: &RangeManifest,
) -> (WarehouseArtifactQuery, WarehouseWindowQuery, culprit_evidence::analytical::evidence::EvidenceCapture) {
    use culprit_synthesis::{collected_evidence::window_fixture, collected_resources::references};
    let token = CollectionCancellation::default();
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
            references: vec![references::from_record(&capture, row).unwrap()],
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
    let (mut service, manifest) = archive(Engine::Mssql, Some(text)).await;
    let (artifact, window, _) = queries(&service, &manifest).await;
    window.validate().unwrap();
    let cancellation = CollectionCancellation::default();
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

    service.roster = Arc::new(Roster::new([Engine::Sqlite]).unwrap());
    let expected = service.roster.require(&Engine::Mssql).unwrap_err();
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
    assert_eq!(culprit_plans::detect(MALFORMED_SHOWPLAN), Some(culprit_plans::PlanFormat::ShowplanXml));
    assert!(culprit_plans::parse_native_plan(MALFORMED_SHOWPLAN, Engine::Mssql).is_err());
    assert_sqlite_refuses(MALFORMED_SHOWPLAN, true).await;
}

#[tokio::test]
async fn foreign_plan_format_is_unavailable_without_admitting_the_format_owner() {
    let mysql = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;
    let malformed = r#"{"query_block":null}"#;
    for text in [mysql, malformed] {
        let (mut service, manifest) = archive(Engine::Postgres, Some(text)).await;
        let (artifact, window, _) = queries(&service, &manifest).await;
        let cancellation = CollectionCancellation::default();
        for roster in [builtin_roster(), Roster::new([Engine::Postgres]).unwrap()] {
            service.roster = Arc::new(roster);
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
async fn canonical_demo_artifact_and_window_serialize_identically_to_saved_interpretation() {
    let (service, manifest) = archive(Engine::Postgres, None).await;
    let (artifact, window, capture) = queries(&service, &manifest).await;
    window.validate().unwrap();
    let cancellation = CollectionCancellation::default();
    let report =
        service.artifacts(&artifact, EvidenceService::artifact_budget(&artifact), &cancellation).await.unwrap();
    let mut legacy = report.clone();
    let field = &mut legacy.records[0].artifacts[0];
    let WarehouseArtifactText::Complete { payload: DefinitionPayload::Available { text, .. } } = &field.payload else {
        panic!("expected complete plan")
    };
    let mut old_plan = culprit_plans::parse_native_plan(text, Engine::Postgres).unwrap();
    old_plan.raw = None;
    old_plan.facts_mut().constants_redacted = true;
    field.plan = Some(Box::new(old_plan));
    assert_eq!(serde_json::to_vec(&report).unwrap(), serde_json::to_vec(&legacy).unwrap());

    let report = service.window(&window, EvidenceReadBudget::default(), &cancellation).await.unwrap();
    let mut legacy = report.clone();
    let old_analysis = culprit_synthesis::collected_evidence::analyze_window_with(
        &[&capture],
        &window.window,
        &service.pipeline,
        &|| Ok(()),
    )
    .unwrap();
    assert!(!old_analysis.sections.is_empty());
    legacy.workload = WindowWorkload::Evaluated { analysis: Box::new(old_analysis) };
    assert_eq!(serde_json::to_vec(&report).unwrap(), serde_json::to_vec(&legacy).unwrap());
}
