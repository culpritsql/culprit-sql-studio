use super::*;
use culprit_core::{CollectedQueryWindowAnalysis, CollectedWindowComparison, CollectedWindowSection, WindowWorkload};
use culprit_model::{
    ComponentVersion, EngineId,
    analysis_provenance::{AnalysisOrigin, AnalysisProvenance, PipelineProvenance},
    derived_diagnosis::{CollectedQueryPopulation, CollectedQueryRuntimeTotals, CollectedRuntimeTimeTotal},
    identity::DatabaseIdentity,
};
use culprit_protocol::{
    IncidentDatabaseSelector, PublishedResourceWindow, WarehouseWindowComparisonQuery,
    collected_analysis::CollectedQueryAnalysisResult, reports::incident_history_report::IncidentHistoryReport,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Mutex};

const PATH: &str = "/api/archive/window-comparison";

fn window(from: &str, until: &str) -> PublishedResourceWindow {
    PublishedResourceWindow { from: format!("2020-01-01T{from}:00Z"), until: format!("2020-01-01T{until}:00Z") }
}

pub(super) fn query() -> WarehouseWindowComparisonQuery {
    let database = DatabaseIdentity::server(ids::MSSQL, "orders", "fixture.invalid", 14333, None);
    WarehouseWindowComparisonQuery {
        resource: PublishedResourceSelector {
            namespace_id: "c".repeat(64),
            database: IncidentDatabaseSelector::from_route(&database).unwrap(),
        },
        baseline: window("08:00", "09:00"),
        recent: window("09:00", "10:00"),
        as_of: "2020-01-01T12:00:00Z".into(),
    }
}

/// One statement that ran 20 times.
fn section(engine: EngineId, total_ms: f64) -> CollectedWindowSection {
    CollectedWindowSection {
        engine,
        analysis_id: "a".repeat(64),
        scope_id: "b".repeat(64),
        native_scope_qualified: true,
        population: CollectedQueryPopulation::Unpartitioned,
        observed: window("08:00", "09:00"),
        inputs: vec![],
        catalog_inputs: vec![],
        context_issues: vec![],
        plan_references: BTreeMap::new(),
        analysis: CollectedQueryAnalysisResult {
            runtime_totals: Some(CollectedQueryRuntimeTotals {
                executions: "20".into(),
                query_identities: "1".into(),
                duration: CollectedRuntimeTimeTotal::Complete { total_ms },
                cpu: CollectedRuntimeTimeTotal::Incomplete,
            }),
            population: CollectedQueryPopulation::Unpartitioned,
            query_inputs: vec![],
            workload: serde_json::from_value(json!({
                "source": "query-store", "windowed": true, "total_time_ms": total_ms, "total_executions": 20,
                "query_count": 1, "queries": [{
                    "id": "7", "text": "SELECT 1", "executions": 20, "total_time_ms": total_ms,
                    "mean_time_ms": total_ms / 20.0, "plans": [], "waits": [],
                }],
            }))
            .unwrap(),
            findings: vec![],
            assessments: vec![],
            locked: vec![],
            limitations: vec![],
            provenance: AnalysisProvenance {
                analyzer: ComponentVersion::unknown("window-comparison-fixture"),
                pipeline: PipelineProvenance { prepare: vec![], checks: vec![], refine: vec![] },
                extensions: vec![],
                origin: AnalysisOrigin::ArchivedTelemetry,
                collection: None,
                previous_analyzer: None,
                baselines: vec![],
            },
        },
        comparison: CollectedWindowComparison {
            rules_version: "1".into(),
            baseline_inputs: vec![],
            recent_inputs: vec![],
            changes: None,
            gaps: vec![],
        },
    }
}

fn report(request: &WarehouseWindowQuery, section: CollectedWindowSection) -> WarehouseWindowReport {
    let history: Value =
        serde_json::from_str(include_str!("../../../../fixtures/incident-history.sample.json")).unwrap();
    let mut history: IncidentHistoryReport = serde_json::from_value(history["ongoing"].clone()).unwrap();
    history.entries.clear();
    WarehouseWindowReport {
        request: request.clone(),
        discovery_complete: true,
        originals: vec![],
        workload: WindowWorkload::Evaluated {
            analysis: Box::new(CollectedQueryWindowAnalysis {
                rules_version: "1".into(),
                requested: request.window.clone(),
                sections: vec![section],
                superseded: vec![],
                gaps: vec![],
            }),
        },
        next: None,
        answers: Default::default(),
        incidents: IncidentReadReport {
            database: request.resource.database.clone(),
            from: request.window.from.clone(),
            until: request.window.until.clone(),
            recorded_before: request.as_of.clone(),
            discovery_complete: true,
            incidents: vec![],
            interpretations: vec![],
            analyses: vec![],
            history,
            relationships: vec![],
            gaps: vec![],
            archive_work: Default::default(),
            candidate_rows: 0,
        },
        incident_limitations: vec![],
        published: vec![],
        gaps: vec![],
        archive_work: Default::default(),
        qualifications: vec![],
        telemetry: None,
    }
}

/// Answer each window with its section, and keep what was asked.
async fn compare(sections: [CollectedWindowSection; 2]) -> (HttpResponse, Vec<WarehouseWindowQuery>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let reads = asked.clone();
    let reader = StubReader {
        window_reply: Some(Arc::new(move |request| {
            let mut reads = reads.lock().unwrap();
            reads.push(request.clone());
            Ok(report(request, sections[reads.len() - 1].clone()))
        })),
        ..Default::default()
    };
    let roster = culprit_portable_roster::builtin_subset(&[ids::MSSQL]).unwrap();
    let app = web_app(Arc::new(reader), test_options(), Arc::new(roster));
    let headers =
        BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
    let body = serde_json::to_vec(&json!({ "connection": test_connection().reference, "request": query() })).unwrap();
    let response =
        app.dispatch(LOOPBACK.parse().unwrap(), "POST", PATH, &headers, &body, &CancellationToken::new()).await;
    let asked = asked.lock().unwrap().clone();
    (response, asked)
}

#[tokio::test]
async fn both_windows_are_read_up_to_one_cutoff_and_judged_by_the_server() {
    let (response, asked) = compare([section(ids::MSSQL, 200.0), section(ids::MSSQL, 400.0)]).await;
    assert_eq!(response.status, 200, "{}", String::from_utf8_lossy(&response.body));
    let request = query();
    assert_eq!(asked, request.windows());
    assert_eq!([&asked[0].window, &asked[1].window], [&request.baseline, &request.recent]);
    assert!(asked.iter().all(|read| read.as_of == request.as_of));

    let reply: Value = serde_json::from_slice(&response.body).unwrap();
    let judged = &reply["populations"][0]["queries"][0];
    assert_eq!((&judged["status"], &judged["ratio"]), (&json!("regressed"), &json!(2.0)));
    assert_eq!(reply.as_object().unwrap().len(), 3, "the windows' other evidence stays with the window route");

    // The archive viewer's own test shows this same reply, so what it says of a slower query is what is judged here.
    // After an intended change, `CULPRIT_UPDATE_GOLDEN=1` rewrites the file.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/window-comparison.sample.json");
    if std::env::var_os("CULPRIT_UPDATE_GOLDEN").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&reply).unwrap() + "\n").unwrap();
    }
    let recorded: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(reply, recorded);
}

/// Neither report may bring evidence of an engine this service doesn't interpret.
#[tokio::test]
async fn an_engine_outside_the_roster_is_refused_in_either_window() {
    for (sections, reads) in [
        ([section(ids::POSTGRES, 200.0), section(ids::MSSQL, 200.0)], 1),
        ([section(ids::MSSQL, 200.0), section(ids::POSTGRES, 200.0)], 2),
    ] {
        let (response, asked) = compare(sections).await;
        assert_ne!(response.status, 200);
        assert_eq!(asked.len(), reads);
        assert!(!String::from_utf8_lossy(&response.body).contains("SELECT 1"));
    }
}
