//! The answers of a ClickHouse server without any trouble, as the collector gets them.
use super::super::{
    capture::{bind, selection},
    recipes::telemetry_recipes,
};
use crate::searched::is_searched_for_incidents;
use culprit_clickhouse_knowledge::reads::{
    CaptureReader, DECLARED_READS, IDENTITY_SQL, Identity, Parameters, Reach, Session,
    shown::{CHECK_COLUMNS_SQL, CHECK_TABLES_SQL},
};
use culprit_core::telemetry::{CollectionRequest, CollectionSelection, RecipeSelector, TelemetryCollection};
use culprit_model::Result;
use culprit_protocol::{CollectionSubject, SourceShutdown, recipes::RecipeSubject};

fn identity() -> Identity {
    Identity {
        node: "node-a".into(),
        database: "sales".into(),
        database_uuid: "637839ab-45c7-4091-b729-94717b33d2e4".into(),
        server_uuid: "0f0b8d3c-6a7e-4a52-9d0c-2f4f5d2b8a11".into(),
        server_run: None,
        uptime_s: 500,
        version: "26.8.36.3".into(),
        observed_at: "2026-01-02 03:04:00.000000".into(),
        timezone: "UTC".into(),
    }
}

struct Healthy;

impl Session for Healthy {
    fn endpoint_labels(&self) -> &str {
        "frontend"
    }
    fn profiled(&self) -> bool {
        true
    }
    fn remember_version(&self, _: &str) {}
    fn shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }

    async fn query(&self, statement: &'static str, _: Parameters, _: Reach) -> Result<Vec<u8>> {
        let rows = match statement {
            IDENTITY_SQL => serde_json::json!([identity()]),
            CHECK_TABLES_SQL | CHECK_COLUMNS_SQL => serde_json::json!([{ "result": 1 }]),
            _ => serde_json::json!([]),
        };
        Ok(serde_json::to_vec(&serde_json::json!({ "data": rows })).unwrap())
    }
}

#[tokio::test]
async fn incidents_are_looked_for_in_every_answer_that_shows_them_first() {
    let mut searched = vec![];
    for recipe in telemetry_recipes() {
        if !DECLARED_READS.questions.opening_reads().contains_key(recipe.id.as_str()) {
            continue;
        }
        let asks = match &recipe.selector {
            RecipeSelector::Collection(TelemetryCollection::Activity) => CollectionSelection::plain_activity(),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(list)) => {
                CollectionSelection::plain_snapshot(*list)
            }
            _ => panic!("{} is a question", recipe.id),
        };
        let subject = match recipe.subjects[..] {
            [RecipeSubject::Shared(_)] => CollectionSubject::Shared { resource: identity().node_identity() },
            _ => CollectionSubject::Database,
        };
        let request = CollectionRequest { subject, selection: asks, budget: recipe.budget.clone() };
        let opened = CaptureReader::new(|| Ok(Healthy), "localhost".into(), 8123, selection(&request), &request.budget);
        let answer = bind(opened.unwrap().observe().await.unwrap(), &request.selection).unwrap().description;
        let is_searched = is_searched_for_incidents(&DECLARED_READS.questions, &recipe.id, &answer);
        assert_eq!(is_searched, Some(true), "nobody looks for incidents in {}", recipe.id);
        searched.push(recipe.id);
    }
    searched.sort();
    assert_eq!(searched, ["clickhouse.activity", "clickhouse.node-health", "clickhouse.operational"]);
}
