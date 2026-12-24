//! What an operator reads about the delay of publication and the gaps between two polls. The polls lie in a month of
//! their own, away from those of the other cases.
use super::*;
use crate::capture_fixtures::{
    activity::activity_evidence_cases,
    collector_connections::{CollectorConnectionCase, collector_connection_evidence},
    derived_diagnoses::derived_diagnosis_output,
};
use culprit_evidence::analytical::query_helpers::QueryHelperAssets;
use culprit_protocol::connection_control::CollectorConnectionNativeLink;

const WINDOW: [&str; 2] = ["2022-02-01T11:59:00Z", "2022-02-01T12:06:00Z"];

/// Two complete polls of one database, between them one whose marker is missing, and at the end one without an answer.
fn polls(catalog: &SchemaCatalog) -> Vec<(Recovery, bool)> {
    let minutes_and_published = [(0, true), (1, false), (2, true), (5, true)];
    let cases = activity_evidence_cases().into_iter().zip(minutes_and_published);
    let polls = cases.map(|((mut source, records), (minute, published))| {
        let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
        let at = |nanos: u32| format!("2022-02-01T12:0{minute}:00.{nanos:09}Z");
        (snapshot.observed_from, snapshot.at, snapshot.observed_until) = (at(0), at(100_000), at(200_000));
        let mut recovery = Recovery::capture("adx:test", catalog.digest(), source, records, 7_100 + minute);
        (recovery.manifest.collected_from, recovery.manifest.collected_until) = (at(0), at(200_000));
        (recovery, published)
    });
    polls.collect()
}

/// A read that the collector finished between the first two polls, and that never reached the warehouse.
fn receipt(catalog: &SchemaCatalog, resource_id: String) -> Recovery {
    let (mut source, mut records) = collector_connection_evidence(CollectorConnectionCase::CompleteCapture);
    let TelemetryRecord::CollectorConnection(receipt) = &mut records[0] else { unreachable!() };
    receipt.collector_started_at = "2022-02-01T12:01:00Z".into();
    receipt.collector_finished_at = "2022-02-01T12:01:01Z".into();
    let source_scope_id = culprit_model::plan::digest(b"source-scope");
    receipt.native = Some(CollectorConnectionNativeLink { resource_id, source_scope_id });
    let SourceObservation::CollectorConnection(description) = &mut source.observation else { unreachable!() };
    description.snapshot_sha256 = receipt.snapshot_sha256().unwrap();
    description.observed_from = receipt.collector_started_at.clone();
    description.observed_until = receipt.collector_finished_at.clone();
    Recovery::capture("adx:test", catalog.digest(), source, records, 7_200)
}

pub(in crate::adapter_conformance::adx::emulator) async fn assert_operator_answers(
    emulator: &Arc<Emulator>,
    catalog: &SchemaCatalog,
) {
    let polls = polls(catalog);
    let resource = polls[0].0.manifest.source.target.telemetry_id().unwrap();
    let mut assets = None;
    let (_, output) = derived_diagnosis_output(false, false);
    for (recovery, published) in polls.into_iter().chain([(receipt(catalog, resource), true)]) {
        let scenario = Scenario::new(recovery, emulator.clone()).await;
        scenario.dispatch(emulator).await;
        if published {
            scenario.publish(emulator).await;
        }
        let (analyzer, rules) = (output.description.analyzer.clone(), output.description.rules_version.clone());
        assets.get_or_insert_with(|| {
            culprit_store_adx::query_assets::configured(binding(&scenario.range, analyzer, rules)).unwrap()
        });
    }
    let assets = assets.unwrap();

    let counts = ["Polls", "Readable", "Pending", "Overdue", "MissingTimes", "CapturesNotPublished"];
    let columns = [("Database", "string")].into_iter().chain(counts.map(|name| (name, "long"))).collect::<Vec<_>>();
    let answer = rows(emulator, &assets, "activity-freshness-standalone", WINDOW, &columns).await;
    let polls = json!(["approved-route", 4, 3, 1, 1, 0, 1]);
    assert!(answer.iter().any(|row| json!(row) == polls), "{answer:?}");

    let columns = [
        ("Database", "string"),
        ("Complete", "long"),
        ("Incomplete", "long"),
        ("Unavailable", "long"),
        ("LongGaps", "long"),
        ("LongestGap", "long"),
        ("BeforeFirstPoll", "long"),
        ("AfterLastPoll", "long"),
    ];
    let answer = rows(emulator, &assets, "poll-gaps-standalone", WINDOW, &columns).await;
    assert_eq!(json!(answer), json!([["approved-route", 2, 0, 1, 2, 240, 60, 240]]));

    let columns = [("Seconds", "long"), ("LikelyReason", "string")];
    let answer = rows(emulator, &assets, "long-poll-gaps-standalone", WINDOW, &columns).await;
    assert_eq!(json!(answer), json!([[240, "source-unavailable"], [120, "publication-pending"]]));

    let recorded = output.incidents[0].entry.recorded_at.datetime();
    let minute = chrono::Duration::minutes(1);
    let window = [(recorded - minute).to_rfc3339(), (recorded + minute).to_rfc3339()];
    let window = [window[0].as_str(), window[1].as_str()];
    let columns = [("Incidents", "long"), ("Readable", "long"), ("MissingTimes", "long")];
    let answer = rows(emulator, &assets, "incident-freshness-standalone", window, &columns).await;
    let readable = |row: &Vec<Value>| row[1].as_u64() > Some(0) && row[2] == json!(0);
    assert!(answer.iter().any(readable), "{answer:?}");
}

async fn rows(
    emulator: &Emulator,
    assets: &QueryHelperAssets,
    name: &str,
    [from, until]: [&str; 2],
    columns: &[(&str, &str)],
) -> Vec<Vec<Value>> {
    let query = &assets.examples.iter().find(|example| example.name == name).unwrap().query;
    // Seconds come with decimals, and whole ones are enough here.
    let value = |(name, kind): &(&str, &str)| match *kind {
        "long" => format!("{name}=tolong({name})"),
        _ => (*name).into(),
    };
    let values = columns.iter().map(value).collect::<Vec<_>>().join(",");
    let parameters = BTreeMap::from([
        ("window_from".into(), json!(format!("datetime({from})"))),
        ("window_until".into(), json!(format!("datetime({until})"))),
    ]);
    let columns = columns
        .iter()
        .map(|(name, kind)| Column { column_name: (*name).into(), column_type: (*kind).into() })
        .collect();
    emulator.values(format!("{}\n| project {values}", query.trim_end()), parameters, columns).await
}
