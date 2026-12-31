//! What a real server knows of a query's text, and what of it Culprit saves.
use super::*;
use std::collections::BTreeMap;

/// The smoke test has sent queries with a private value each, and says for which of them the server has the whole text.
/// `records` is everything that the regular report of a collector saves.
pub(super) async fn verify_saved_texts(
    provider: &ClickHouseBinding,
    snapshot: &Snapshot,
    request: &CollectionRequest,
    records: &[TelemetryRecord],
) {
    let texts = std::env::var("CULPRIT_TEST_CLICKHOUSE_TEXTS").unwrap();
    let texts: BTreeMap<String, bool> = serde_json::from_str(&texts).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let shared = culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(&shared).unwrap();
    names_no_value("a shared scan", &shared);
    let mut reported = BTreeMap::new();
    for record in records {
        names_no_value("the regular report", record);
        let Some(ClickHouseObservation::QueryFamily(family)) = observed(record) else { continue };
        let runs = family.resources.iter().flat_map(|resources| &resources.examples);
        for run in runs.filter(|run| texts.contains_key(&run.focus.query_id)) {
            reported.insert(run.focus.query_id.clone(), (run.focus.clone(), family.sample.clone()));
        }
    }
    assert_eq!(reported.keys().collect::<Vec<_>>(), texts.keys().collect::<Vec<_>>());
    for (name, (run, in_report)) in reported {
        let selection = selection_of(Box::new(ClickHouseInvestigation {
            target: snapshot.identity.clone().unwrap(),
            request: run,
            mentioned: None,
            earlier_request: None,
            table: None,
        }));
        let request = CollectionRequest { selection, ..request.clone() };
        let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
        source.describe().await.unwrap();
        let page = source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
        let CollectionRead::Page { records, .. } = page else { panic!("{name} has no run of its own") };
        source.finish().await.unwrap();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        records.iter().for_each(|record| names_no_value(&name, record));
        let run = records.iter().filter_map(observed).find_map(|point| match point {
            ClickHouseObservation::Execution(run) => Some(run),
            _ => None,
        });
        let in_answer = run.and_then(|run| run.statement.clone()).unwrap();
        println!("{name}: the report has {in_report:?}, and the answer about its run {in_answer:?}");
        for text in [in_report, in_answer] {
            assert_eq!(text.whole_text().is_some_and(|text| !text.is_empty()), texts[&name], "{name}: {text:?}");
        }
    }
}

fn names_no_value(place: &str, saved: &impl serde::Serialize) {
    let saved = serde_json::to_string(saved).unwrap();
    if let Some(at) = saved.find("private") {
        let around = |from: usize, to: usize| saved.get(from..to.min(saved.len())).unwrap_or(&saved);
        panic!("{place} has a value: {}", around(at.saturating_sub(120), at + 40));
    }
}
