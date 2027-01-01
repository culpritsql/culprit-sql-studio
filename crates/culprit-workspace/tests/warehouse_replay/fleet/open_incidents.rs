//! Which open incidents the row of a database has, how many questions that takes, and what it says if some are left out.
use super::*;
use crate::capture_fixtures::{derived_diagnoses::empty_derived_diagnosis_output, diagnostics::activity_original};
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity};
use culprit_protocol::{
    IncidentDatabaseSelector, MAX_WAREHOUSE_FLEET_PAGE_ROWS, SourcePartition, diagnostic_revision::TroubleOf,
};

/// More than one answer of the archive holds.
const MANY: usize = 2_000;

async fn list(fixture: &ReadOnlyFixture) -> WarehouseFleetReport {
    let request = WarehouseFleetRequest {
        as_of: "2020-01-01T12:15:00Z".into(),
        page_rows: MAX_WAREHOUSE_FLEET_PAGE_ROWS,
        ..Default::default()
    };
    service(fixture, culprit_portable_roster::builtin_roster())
        .fleet(&request, EvidenceService::fleet_budget(), &CancellationToken::new())
        .await
        .unwrap()
}

fn says_that_some_are_missing(report: &WarehouseFleetReport) -> bool {
    let sentence = culprit_model::t!("fleet.reader.open_left_out");
    let says = report.qualifications.contains(&sentence);
    assert_eq!(report.gaps.contains(&WarehouseFleetGap::OpenIncidentsNotRead), says);
    says
}

/// A server whose requests wait for memory, as its own poll saw it, and the server's name in a poll of a database.
fn short_of_memory() -> (CollectionDescription, Vec<TelemetryRecord>, SourcePartition) {
    let (mut source, mut analysis) = derived_diagnosis_output(true, false);
    for incident in &mut analysis.incidents {
        incident.entry.trouble_of = TroubleOf::Server;
    }
    analysis.validate().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(analysis.description.clone()));
    let CollectionTarget::Shared(server) = &source.target else { panic!("a whole server") };
    let ran_on = SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: Some("first-start".into()) };
    (source, analysis.into_records().collect(), ran_on)
}

/// A page of databases of one server, each with its newest poll, and the analysis of the server's own poll.
async fn page_of_one_server() -> ReadOnlyFixture {
    let (source, records, ran_on) = short_of_memory();
    let mut fixture =
        ReadOnlyFixture::capture_at(source, records, 880_100, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
    for number in 0..MAX_WAREHOUSE_FLEET_PAGE_ROWS {
        let mssql = culprit_portable_roster::engine_ids::MSSQL;
        let database = DatabaseIdentity::server(mssql, &format!("shop-{number}"), "pool.example.test", 1433, None);
        let (poll, request) = activity_original(database.into(), ran_on.clone());
        let sequence = 880_101 + u64::from(number);
        let (from, until) = ("2020-01-01T12:10:00Z", "2020-01-01T12:10:01Z");
        fixture = fixture.append(poll, vec![request.into()], sequence, from, until).await;
    }
    fixture
}

#[tokio::test]
async fn an_open_incident_stays_in_the_list_when_a_later_analysis_of_the_database_knows_nothing_of_it() {
    let (source, records) = derived_diagnosis_evidence_cases().remove(0);
    let (quiet, nothing) = empty_derived_diagnosis_output(false);
    assert_eq!(quiet.target.telemetry_id().unwrap(), source.target.telemetry_id().unwrap());
    let fixture = ReadOnlyFixture::capture_at(source, records, 880_090, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z")
        .await
        .append(quiet, nothing.into_records().collect(), 880_091, "2020-01-01T12:10:00Z", "2020-01-01T12:10:05Z")
        .await;
    let report = list(&fixture).await;
    let [row] = report.rows.as_slice() else { panic!("one database") };
    assert_eq!(row.freshness, WarehouseFleetFreshness::Observed);
    assert_eq!((row.active_incidents, row.high_findings), (1, 0));
    assert!(row.needs_attention() && !says_that_some_are_missing(&report));
    assert_eq!(fixture.store.incident_queries(), 1);
}

#[tokio::test]
async fn a_whole_page_of_databases_asks_once_for_their_server_and_reads_its_analysis_once() {
    let fixture = page_of_one_server().await;
    let read_before = fixture.store.row_queries();
    let report = list(&fixture).await;
    assert_eq!(report.rows.len(), MAX_WAREHOUSE_FLEET_PAGE_ROWS as usize);
    let sentence = report.rows[0].at_the_server.clone().expect("the incident of its server");
    assert!(sentence.contains("Orders production"), "{sentence}");
    assert!(report.rows.iter().all(|row| row.at_the_server.as_ref() == Some(&sentence) && row.needs_attention()));
    assert!(!says_that_some_are_missing(&report));
    assert_eq!(fixture.store.incident_queries(), 1);
    assert_eq!(fixture.store.fleet_queries(), 2, "one for the rows, and one for where they ran");
    assert_eq!(fixture.store.row_queries() - read_before, 1, "the manifest of a poll names its server");
}

#[tokio::test]
async fn a_database_that_moved_to_another_server_has_nothing_of_the_old_one() {
    let (source, records, ran_on) = short_of_memory();
    let SourcePartition::InstanceLocal { member: Some(old), .. } = &ran_on else { panic!("a server") };
    let new = SharedResourceIdentity { native: NativeIdentity::new("another server"), ..old.clone() };
    let moved = SourcePartition::InstanceLocal { member: Some(new), epoch: Some("first-start".into()) };
    let mut fixture =
        ReadOnlyFixture::capture_at(source, records, 880_100, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
    for (sequence, name, server) in [(880_101, "stayed", ran_on), (880_102, "moved", moved)] {
        let mssql = culprit_portable_roster::engine_ids::MSSQL;
        let database = DatabaseIdentity::server(mssql, name, "pool.example.test", 1433, None);
        let (poll, request) = activity_original(database.into(), server);
        let (from, until) = ("2020-01-01T12:10:00Z", "2020-01-01T12:10:01Z");
        fixture = fixture.append(poll, vec![request.into()], sequence, from, until).await;
    }
    let report = list(&fixture).await;
    let mut shown: Vec<_> =
        report.rows.iter().map(|row| (row.database_name.as_str(), row.at_the_server.is_some())).collect();
    shown.sort_unstable();
    assert_eq!(shown, [("moved", false), ("stayed", true)]);
}

#[tokio::test]
async fn thousands_of_open_incidents_elsewhere_cost_one_more_question_and_hide_nothing() {
    for (kind, key) in [("instance", "e"), ("database", "d")] {
        let fixture = page_of_one_server().await.with_more_open_incidents(kind, &key.repeat(64), MANY);
        let report = list(&fixture).await;
        assert!(report.rows.iter().all(|row| row.at_the_server.is_some()), "{kind}");
        assert!(!says_that_some_are_missing(&report), "{kind}");
        // Those of other databases don't even fill the first answer.
        assert_eq!(fixture.store.incident_queries(), if kind == "database" { 1 } else { 2 }, "{kind}");
    }
}

#[tokio::test]
async fn the_list_says_that_open_incidents_are_missing_if_its_own_databases_have_too_many() {
    let (source, records) = derived_diagnosis_evidence_cases().remove(0);
    let own = IncidentDatabaseSelector::from_route(source.target.database().unwrap()).unwrap();
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 880_090, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
    let fixture = fixture.with_more_open_incidents("database", own.key(), MANY);
    let report = list(&fixture).await;
    assert_eq!(report.rows.len(), 1);
    assert!(says_that_some_are_missing(&report));
    assert_eq!(fixture.store.incident_queries(), 5, "the first question, and the four answers that it reads at most");
}
