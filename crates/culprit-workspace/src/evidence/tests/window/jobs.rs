use super::*;
use crate::capture_fixtures::{
    jobs::{JobsCase, jobs_evidence},
    mysql_events::{MysqlEventsCase, mysql_events_evidence},
};
use culprit_model::SectionStatus;
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE;
use culprit_protocol::{
    DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS, PublishedResourceRequest, PublishedResourceWindow, WarehouseWindowQuery,
    WarehouseWindowView,
};
use std::sync::Arc;

async fn selected_window(source: CollectionDescription, rows: Vec<TelemetryRecord>) -> WarehouseWindowReport {
    let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
    let collected = ["2026-11-21T00:00:00Z", "2026-11-21T00:00:01Z"];
    let mut fixture = Fixture::capture_collected(source, rows, collected).await;
    fixture.service.set_test_roster(Arc::new(roster));
    let budget = EvidenceReadBudget::default();
    let cancel = CancellationToken::new();
    let resources = fixture.service.resources(&PublishedResourceRequest::default(), budget, &cancel).await.unwrap();
    let [resource] = resources.resources.as_slice() else { panic!("one authenticated Jobs original") };
    let request = WarehouseWindowQuery {
        resource: resource.selector.clone(),
        window: PublishedResourceWindow { from: "2026-11-14T00:00:00Z".into(), until: "2026-11-22T00:00:00Z".into() },
        as_of: "2030-01-01T00:00:00Z".into(),
        view: WarehouseWindowView::CompatibleWorkload,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    fixture.service.window(&request, budget, &cancel).await.unwrap()
}

#[tokio::test]
async fn selected_jobs_window_preserves_original_clock_and_filters_native_metrics() {
    let (source, rows) = jobs_evidence(JobsCase::Failed);
    let header = source.observation.snapshot().unwrap();
    let expected_key = rows
        .iter()
        .find_map(|record| match record {
            TelemetryRecord::Operational(row) if row.source == TIMESCALE_JOB_RUNS_SOURCE => Some(row.key.clone()),
            _ => None,
        })
        .unwrap();
    let report = selected_window(source.clone(), rows).await;
    let [original] = report.originals.as_slice() else { panic!("one selected original") };
    let telemetry = report.telemetry.as_ref().unwrap();
    let [point] = telemetry.jobs.as_slice() else { panic!("one Jobs section") };
    assert_eq!(point.original, original.original);
    assert!(point.read_complete);
    assert_eq!(
        serde_json::to_value(&point.native_clock).unwrap(),
        serde_json::to_value(source.observation.envelope().native_clock()).unwrap()
    );
    assert_eq!(point.section.header.provenance.taken_at.as_str(), header.observed_until);
    assert!(point.section.header.provenance.database.is_none());
    assert_eq!(point.section.header.observed_rows, Some(header.records));
    let run = point.section.rows.iter().find(|row| row.observation_key == expected_key).unwrap();
    assert!(
        run.metrics
            .iter()
            .any(|metric| metric.is("view.jobs.metric.sql_state") && metric.text.as_deref() == Some("53200"))
    );
    assert!(run.metrics.iter().all(|metric| !metric.is("view.jobs.metric.run_id")));
    let wire = serde_json::to_value(&report).unwrap();
    let jobs = &wire["telemetry"]["jobs"][0];
    assert!(jobs.get("report").is_none());
    assert!(jobs["section"]["rows"].as_array().unwrap().iter().all(|row| row["entry"]["verification"].is_array()));
    assert!(!jobs.to_string().contains("current_configuration_check"));
}

#[tokio::test]
async fn selected_jobs_window_distinguishes_measured_empty_and_unavailable() {
    for (case, status, count) in [
        (MysqlEventsCase::Empty, SectionStatus::Empty, Some(0)),
        (MysqlEventsCase::Unavailable, SectionStatus::Unavailable, None),
    ] {
        let (source, rows) = mysql_events_evidence(case);
        let report = selected_window(source, rows).await;
        let [point] = report.telemetry.as_ref().unwrap().jobs.as_slice() else { panic!("coverage survives zero rows") };
        assert!(point.section.rows.is_empty());
        let header = &point.section.header;
        assert_eq!((header.status, header.observed_rows), (status, count));
        if status == SectionStatus::Unavailable {
            let [reason] = header.unavailable_reasons.as_slice() else { panic!("source reason retained") };
            assert_eq!(reason.source.as_str(), MYSQL_SCHEDULED_EVENTS_SOURCE);
            assert!(!reason.message.text().is_empty());
        } else {
            assert!(header.unavailable_reasons.is_empty());
        }
    }
}
