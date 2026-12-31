//! SQL Server ran out of memory. That happened to the server and to none of its databases, and whoever looks one of them
//! up has to hear of it. The tests of the running collector do the same with PostgreSQL.
use super::*;
use crate::capture_fixtures::{
    MssqlFact,
    activity::activity_evidence_cases,
    diagnostic_originals::{DiagnosticOriginalCase, diagnostic_original_evidence},
};
use culprit_core::facts::EngineFact;
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_protocol::{PublishedResourceWindow, WarehouseWindowQuery, WarehouseWindowView};

const CONNECTION: &str = "shop-server";
const CULPRIT: &str = "A limit of the service is responsible: committed_memory_target_mb. It was 8192 MB at that time. 8190 MB of it was in use.";

struct Server {
    fixture: Fixture,
    /// The incident as the warehouse has it.
    rows: Vec<Vec<serde_json::Value>>,
    server: PublishedResourceSelector,
    database: PublishedResourceSelector,
    at: String,
}

impl Server {
    async fn out_of_memory() -> Self {
        let (memory, mut rows) = diagnostic_original_evidence(DiagnosticOriginalCase::Memory);
        rows.iter_mut().for_each(it_used_all_that_it_may_use);
        // SQL Server says with each poll of a database on which server it runs.
        let (mut polled, sessions) = activity_evidence_cases().remove(0);
        polled.partition = memory.partition.clone();
        let SourceObservation::Activity { snapshot, .. } = &mut polled.observation else { panic!("no poll") };
        snapshot.epoch = memory.partition.native_epoch().map(str::to_owned);
        let database = polled.target.clone();
        let fixture = Fixture::capture(polled, sessions).await;
        let original = fixture.append_capture(memory.clone(), rows, 100_001).await;

        let token = CancellationToken::new();
        fixture.objects.allow_payloads.store(true, Ordering::SeqCst);
        let mut session = fixture.service.session(IncidentRequest::default_budget(), &token).unwrap();
        let basis = session.read(original.range_id(), &[EvidenceFamily::OperationalSamples]).await.unwrap();
        let revision = opened(&basis);
        let revision = append_revision(&fixture, &memory.target, revision, capture_ref(&original), 100_002).await;
        let revision = session.read(revision.range_id(), &[EvidenceFamily::OperationalSamples]).await.unwrap();
        fixture.objects.allow_payloads.store(false, Ordering::SeqCst);

        let diagnosis = analyzed(&revision, &basis);
        let [incident] = diagnosis.incidents.as_slice() else { panic!("{:#?}", diagnosis.incidents) };
        let at = incident.entry.first_seen_at.to_string();
        let source = CollectionDescription {
            target: memory.target.clone(),
            partition: SourcePartition::Target,
            source: DERIVED_DIAGNOSIS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::DerivedDiagnosis(Box::new(diagnosis.description.clone())),
        };
        let collected = [ANALYZED_AT, ANALYZED_AT];
        let gold = fixture.append_collected(source, diagnosis.into_records().collect(), 100_003, collected).await;
        let rows = fixture.rows_for(&gold, TelemetryStream::DerivedIncidents);
        let (server, database) = (selected(&fixture, &memory.target).await, selected(&fixture, &database).await);
        Self { rows, server, database, at, fixture }
    }

    /// What was asked for, in this order, and what the warehouse has of it.
    fn has(&self, asked: &[&PublishedResourceSelector]) {
        let rows_of = |selector: &&PublishedResourceSelector| match selector.database == self.server.database {
            true => self.rows.clone(),
            false => vec![],
        };
        self.fixture.store.candidate_requests.lock().unwrap().clear();
        self.fixture.candidate_pages(asked.iter().map(rows_of).collect());
    }

    fn was_asked(&self, asked: &[&PublishedResourceSelector]) {
        let requests = self.fixture.store.candidate_requests.lock().unwrap();
        let requests: Vec<_> = requests.iter().map(|request| request.selection.database().unwrap()).collect();
        assert_eq!(requests, asked.iter().map(|selector| &selector.database).collect::<Vec<_>>());
    }
}

async fn selected(fixture: &Fixture, target: &CollectionTarget) -> PublishedResourceSelector {
    let everything = culprit_protocol::PublishedResourceRequest::default();
    let token = CancellationToken::new();
    let found = fixture.service.resources(&everything, EvidenceReadBudget::default(), &token).await.unwrap();
    let [database] = found.resources.as_slice() else { panic!("a list has databases only: {:#?}", found.resources) };
    let own = IncidentDatabaseSelector::of(target).unwrap().unwrap();
    PublishedResourceSelector { database: own, ..database.selector.clone() }
}

fn opened(basis: &culprit_core::evidence::EvidenceCapture) -> DiagnosticRevision {
    let original = basis.verified_original().unwrap();
    let references: Vec<_> = (0..original.records().len()).map(|at| original.reference(at).unwrap()).collect();
    let rows = original.records().iter().zip(&references);
    let rows: Vec<_> =
        rows.map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record }).collect();
    let observed =
        observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], "2020-01-01T12:00:02Z");
    let episode = observed.unwrap().revisions.remove(0).episode.finish_original_observation_planning().unwrap();
    DiagnosticRevision::between(None, episode, "2020-01-01T12:00:03Z").unwrap().unwrap()
}

fn analyzed(
    revision: &culprit_core::evidence::EvidenceCapture,
    basis: &culprit_core::evidence::EvidenceCapture,
) -> DerivedDiagnosis {
    let [revision, basis] = [revision, basis].map(|capture| capture.verified_original().unwrap());
    let pipeline = std::sync::Arc::new(culprit_core::analysis::Pipeline::builtin());
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let display = DerivedDisplayContext { connection_alias: CONNECTION.into(), environment: None, database_name: None };
    crate::checks_synthesis::ChecksSynthesizer::new_in(pipeline, "whole-server-1", roster)
        .unwrap()
        .analyze_originals(&[&revision, &basis], ANALYZED_AT, &display, vec![])
        .unwrap()
}

fn it_used_all_that_it_may_use(row: &mut TelemetryRecord) {
    let TelemetryRecord::Operational(row) = row else { panic!("not an event") };
    let culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlOutOfMemory(event))) = &mut row.body
    else {
        panic!("another event")
    };
    // https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-os-out-of-memory-events
    (event.oom_cause, event.oom_cause_desc) = (2, "MEMORY_LOW".into());
    (event.committed_memory_mb, event.committed_memory_target_mb) = (8_190, 8_192);
}

/// One incident with its title and its culprit.
fn tells_of_the_server(report: &culprit_core::IncidentReadReport) {
    let [incident] = report.incidents.as_slice() else { panic!("{:?}", report.gaps) };
    assert_eq!(incident.entry.target_scope, culprit_model::MeasurementScope::Server);
    let says = crate::presentation::native::incidents(report);
    for said in ["engine memory shortage", CULPRIT] {
        assert!(says.contains(said), "{says}");
    }
    assert!(report.discovery_complete, "{:?}", report.gaps);
}

/// The command line asks by name, and an assistant and the app ask with a selector.
#[tokio::test]
async fn an_incident_of_a_whole_server_is_found_by_the_name_of_its_connection_and_by_its_own_selector() {
    let whole = Server::out_of_memory().await;
    let (service, token) = (&whole.fixture.service, CancellationToken::new());
    let asked = [&whole.server, &whole.server];

    whole.has(&asked);
    let budget = IncidentRequest::default_budget();
    let around = crate::IncidentTime::Around(&whole.at);
    let report = service.incident_named(CONNECTION, around, budget, &token).await.unwrap();
    tells_of_the_server(&report);
    whole.was_asked(&asked);

    whole.has(&asked);
    let report = service.resource_incident(&whole.server, around, budget, &token).await.unwrap();
    tells_of_the_server(&report);
    whole.was_asked(&asked);
}

/// Each way to read the hours of a database, except for the history of its statements and the early warnings, which this
/// incident doesn't belong to.
#[tokio::test]
async fn whoever_opens_a_database_reads_what_happened_to_its_server() {
    let whole = Server::out_of_memory().await;
    let views = [WarehouseWindowView::PublishedAnswers, WarehouseWindowView::CompatibleWorkload];
    for view in views {
        whole.has(&[&whole.server]);
        let request = WarehouseWindowQuery {
            resource: whole.database.clone(),
            window: PublishedResourceWindow {
                from: "2020-01-01T11:55:00Z".into(),
                until: "2020-01-01T12:05:00Z".into(),
            },
            as_of: chrono::Utc::now().to_rfc3339(),
            view,
            page_rows: 8,
            after: None,
        };
        let (budget, token) = (IncidentRequest::default_budget(), CancellationToken::new());
        let report = whole.fixture.service.window(&request, budget, &token).await.unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let says = crate::presentation::native::window(&report, &roster).unwrap();
        assert!(says.contains(CULPRIT), "{view:?}: {:?}\n{says}", report.gaps);
        crate::admit_window_reply(&roster, &report, &whole.database.database).unwrap();
    }
}

/// The list of databases is where a person and an assistant begin. The database is polled at 12:00.
#[tokio::test]
async fn whoever_looks_a_database_up_hears_what_happened_to_its_server() {
    let whole = Server::out_of_memory().await;
    let token = CancellationToken::new();
    let around = crate::IncidentTime::Around("2020-01-01T12:00:00Z");
    // Its own incidents, those of its server, and then every revision of what was found.
    let asked = [&whole.database, &whole.server, &whole.server];
    for by in ["app", "assistant"] {
        whole.has(&asked);
        let (service, resource, budget) = (&whole.fixture.service, &whole.database, IncidentRequest::default_budget());
        let report = match by {
            "app" => service.resource_incident(resource, around, budget, &token).await,
            _ => crate::WarehouseIncidentReader::incident(service, resource, around, &token).await,
        };
        let report = report.unwrap();
        assert_eq!(report.database, whole.database.database, "{by}");
        tells_of_the_server(&report);
        whole.was_asked(&asked);
    }
}
