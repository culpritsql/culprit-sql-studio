//! The KQL half of the shared cases and the guide's example.
use super::*;
use crate::{
    adapter_conformance::interval_views::{COUNTS, LABEL, LISTED, UNIDENTIFIED_LABEL, assert_verdicts},
    capture_fixtures::{
        derived_diagnoses::labeled_diagnosis,
        interval_reads::{IntervalCase, IntervalRead, cases, requested, unidentified},
    },
};
use culprit_evidence::analytical::query_helpers::QueryHelperAssets;

pub(super) async fn assert_shared_cases(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    let (identified, other) = (cases(), unidentified());
    label(emulator, catalog, &other.reads[0], UNIDENTIFIED_LABEL).await;
    let assets = label(emulator, catalog, &identified[0].reads[0], LABEL).await;
    for read in identified.into_iter().chain([other]).flat_map(|case| case.reads) {
        deliver(emulator, catalog, read).await;
    }
    assert_cases(emulator, &assets, LABEL, &cases()).await;
    assert_cases(emulator, &assets, UNIDENTIFIED_LABEL, &[unidentified()]).await;
    let columns = [("Total", "string")].into_iter().chain(COUNTS.map(|name| (name, "long"))).collect::<Vec<_>>();
    let query = format!(
        "{}\n| project Total=tostring(Executions),{}",
        example(&assets, "query-store-executions"),
        COUNTS.join(",")
    );
    let answer = values(emulator, query.clone(), LABEL, &columns).await;
    assert_eq!(answer, [[json!("800"), json!(5), json!(1), json!(3), json!(1), json!(0)]]);
    let answer = values(emulator, query, UNIDENTIFIED_LABEL, &columns).await;
    assert_eq!(answer, [[json!(""), json!(0), json!(0), json!(0), json!(0), json!(1)]], "no total isn't zero");
}

/// Publish a diagnosis, because a query names a database by the label of one.
async fn label(
    emulator: &Arc<Emulator>,
    catalog: &SchemaCatalog,
    read: &IntervalRead,
    label: &str,
) -> QueryHelperAssets {
    let (source, output) = labeled_diagnosis(read.source.target.clone(), label);
    let mut capture = read.capture.clone();
    capture.observation_id.push_str("-diagnosis");
    let (analyzer, rules) = (output.description.analyzer.clone(), output.description.rules_version.clone());
    let records = output.into_records().collect();
    let recovery = Recovery::capture_as("adx:test", catalog.digest(), source, records, capture);
    let scenario = Scenario::new(recovery, emulator.clone()).await;
    scenario.dispatch(emulator).await;
    scenario.publish(emulator).await;
    culprit_store_adx::query_assets::configured(binding(&scenario.range, analyzer, rules)).unwrap()
}

async fn deliver(emulator: &Arc<Emulator>, catalog: &SchemaCatalog, read: IntervalRead) {
    let recovery = Recovery::capture_as("adx:test", catalog.digest(), read.source, read.records, read.capture);
    let scenario = Scenario::new(recovery, emulator.clone()).await;
    scenario.dispatch(emulator).await;
    if read.published {
        scenario.publish(emulator).await;
    }
    if read.loses_a_row {
        // The emulator can't delete one row. A row in the wrong place makes the batch just as incomplete.
        let objects = scenario.blobs.objects.lock().unwrap();
        let (_, rows) = objects.iter().find(|(key, _)| key.starts_with("ready/CulpritQueryRuntimeV1/")).unwrap();
        let first = rows.split(|byte| *byte == b'\n').next().unwrap();
        let mut row: Value = serde_json::from_slice(first).unwrap();
        row["RowOrdinal"] = json!(99);
        emulator.ingest("CulpritQueryRuntimeV1", &serde_json::to_vec(&row).unwrap());
    }
}

fn example<'a>(assets: &'a QueryHelperAssets, name: &str) -> &'a str {
    &assets.examples.iter().find(|example| example.name == name).unwrap().query
}

async fn values(emulator: &Emulator, query: String, label: &str, columns: &[(&str, &str)]) -> Vec<Vec<Value>> {
    let window = requested();
    let parameters = BTreeMap::from([
        ("resource".into(), json!(label)),
        ("window_from".into(), json!(format!("datetime({})", window.from))),
        ("window_until".into(), json!(format!("datetime({})", window.until))),
    ]);
    let columns = columns
        .iter()
        .map(|(name, kind)| Column { column_name: (*name).into(), column_type: (*kind).into() })
        .collect();
    emulator.values(query, parameters, columns).await
}

async fn assert_cases(emulator: &Emulator, assets: &QueryHelperAssets, label: &str, cases: &[IntervalCase]) {
    for form in ["window", "standalone"] {
        let rows = |family: &str| example(assets, &format!("query-store-{family}-{form}")).to_owned();
        let listed = format!("{}\n| project {}", rows("interval"), LISTED.join(","));
        let columns = LISTED.into_iter().zip(["string", "string", "bool", "bool", "long"]).collect::<Vec<_>>();
        let listed = values(emulator, listed, label, &columns).await;
        let totals = async |family: &str, value: &str| {
            let query = format!(
                "{}\n| summarize Sum={value} by IntervalId | project Id=IntervalId,Total=tostring(Sum)",
                rows(family)
            );
            values(emulator, query, label, &[("Id", "string"), ("Total", "string")]).await
        };
        let executions = totals("runtime", "sum(Executions)").await;
        let waits = totals("wait", "count()").await;
        assert_verdicts(cases, &listed, &executions, &waits);
    }
}
