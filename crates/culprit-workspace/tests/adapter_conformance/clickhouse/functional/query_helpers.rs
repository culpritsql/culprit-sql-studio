use super::*;
use culprit_protocol::DiagnosticLifecycle;

use crate::adapter_conformance::store_conformance::{assert_the_read_begins_with_the_worst, worst_first};
use culprit_evidence::analytical::query_helpers::{QueryHelperBinding, QueryHelperPolicy};
async fn count(server: &Server, call: &str) -> u64 {
    server.values(format!("SELECT count() AS n FROM {call}"), BTreeMap::new(), &[("n", "UInt64")]).await[0][0]
        .as_u64()
        .unwrap()
}
async fn assert_first_unavailable(server: &Server, label: &str, asof: i64) {
    let query = format!(
        "SELECT DISTINCT State,UnavailableFirstObservations FROM FriendlySmokeStatus(resource='{label}',asof=fromUnixTimestamp64Nano({asof}),max_age_seconds=315360000)"
    );
    let state =
        server.values(query, BTreeMap::new(), &[("State", "String"), ("UnavailableFirstObservations", "UInt64")]).await;
    assert_eq!(state, vec![vec![json!("first-observation-unavailable"), json!(1)]]);
}
/// One question gives incidents and findings alike, with their whole rows: the kind, the case, the state of the row, how
/// many there are in all, whether it goes on, and whether it has a title.
async fn answers(server: &Server, label: &str, until: i64) -> Vec<Vec<Value>> {
    let call = format!(
        "FriendlySmokeAnswers(resource='{label}',window_from=toDateTime64('2019-01-01',9,'UTC'),window_until=fromUnixTimestamp64Nano({until}))"
    );
    let query = format!(
        "SELECT Kind,CaseId,State,toUInt64(Cases) AS Cases,IsOpen,toBool(notEmpty(ifNull(Title,''))) AS Titled FROM {call} ORDER BY Rank"
    );
    let columns = [
        ("Kind", "String"),
        ("CaseId", "String"),
        ("State", "String"),
        ("Cases", "UInt64"),
        ("IsOpen", "Bool"),
        ("Titled", "Bool"),
    ];
    server.values(query, BTreeMap::new(), &columns).await
}
pub(super) async fn run(server: &Server, catalog: &SchemaCatalog) {
    let (source, output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    assert_eq!(output.incidents[0].entry.revision.get(), 1);
    assert_eq!(output.incidents[0].entry.lifecycle, DiagnosticLifecycle::Active);
    let label = output.description.display.connection_alias.replace('\\', "\\\\").replace('\'', "\\'");
    let original_time = output.incidents[0].entry.recorded_at.datetime();
    let from = (original_time - chrono::Duration::minutes(1)).timestamp_nanos_opt().unwrap();
    let until = (original_time + chrono::Duration::minutes(1)).timestamp_nanos_opt().unwrap();
    let after = (original_time + chrono::Duration::days(8)).timestamp_nanos_opt().unwrap();
    // The status only counts an incident of which there was news in the last seven days.
    let within_a_week = (original_time + chrono::Duration::days(6)).timestamp_nanos_opt().unwrap();
    // An alert asks what arrived. All of it is about 2020, and it arrives while the test runs.
    let arrived = "from=now64(9,'UTC')-INTERVAL 1 HOUR,until=now64(9,'UTC'),asof=now64(9,'UTC')";
    let first = Scenario::new(
        server,
        Recovery::capture(
            server.client.destination(),
            catalog.digest(),
            source.clone(),
            output.clone().into_records().collect(),
            6_100,
        ),
    )
    .await;
    let binding = QueryHelperBinding::new(
        QueryHelperPolicy {
            name: "FriendlySmoke".into(),
            analyzer: output.description.analyzer.clone(),
            rules_version: output.description.rules_version.clone(),
            history_from: "2019-01-01T00:00:00Z".into(),
            regression_checks: culprit_core::analysis::regression_checks(),
        },
        &first.range.manifest().contract,
        first.range.store_id(),
    )
    .unwrap();
    for command in culprit_store_clickhouse::query_assets::configured(binding).unwrap().commands {
        server.execute(&command);
    }
    first.dispatch().await;
    assert_eq!(count(server, &format!("FriendlySmokeIncidentsDuring(resource='{label}',window_from=fromUnixTimestamp64Nano({from}),window_until=fromUnixTimestamp64Nano({until}))")).await, 0,
        "a convenience wrapper cannot expose an unpublished Gold row or resource label");
    assert_eq!(count(server, &format!("FriendlySmokeResources(asof=fromUnixTimestamp64Nano({after}))")).await, 0);
    assert!(answers(server, &label, after).await.is_empty(), "nothing is told before it is published");
    first.publish().await;
    assert_eq!((output.incidents.len(), output.findings.len()), (1, 1));
    assert_eq!(json!(answers(server, &label, after).await), json!(worst_first(&output)));
    let indexes = Arc::new(culprit_evidence::analytical::indexes::ProjectionIndexes::new(first.indexes.clone()));
    let reader = culprit_store_clickhouse::evidence::new(server.client.clone(), indexes).unwrap();
    assert_the_read_begins_with_the_worst(&reader, &first.range, &output).await;
    let window = format!(
        "resource='{label}',window_from=fromUnixTimestamp64Nano({from}),window_until=fromUnixTimestamp64Nano({until})"
    );
    assert_eq!(count(server, &format!("FriendlySmokeIncidentsDuring({window})")).await, 1);
    let namespace_window = format!(
        "from=fromUnixTimestamp64Nano({from}),until=fromUnixTimestamp64Nano({until}),asof=fromUnixTimestamp64Nano({after})"
    );
    assert_eq!(count(server, &format!("FriendlySmokeIncidentWindow({namespace_window})")).await, 1);
    assert_eq!(count(server, &format!("FriendlySmokeNewIncidentWindow({arrived})")).await, 1);
    assert_eq!(count(server, &format!("FriendlySmokeNewIncidentWindow({namespace_window})")).await, 0);
    assert_eq!(
        count(
            server,
            &format!("FriendlySmokeCollectionStatus(asof=fromUnixTimestamp64Nano({after}),max_age_seconds=315360000)")
        )
        .await,
        0,
        "publishing Gold does not prove a fresh source acquisition"
    );

    for family in ["Findings", "Changes"] {
        assert_eq!(count(server, &format!("FriendlySmoke{family}During(resource='{label}',window_from=toDateTime64('2019-01-01',9,'UTC'),window_until=fromUnixTimestamp64Nano({after}))")).await, 1);
    }

    let alerts = format!(
        "FriendlySmokeRecordedIncidentAlertsDuring(resource='{label}',window_from=now64(9,'UTC')-INTERVAL 1 HOUR,window_until=now64(9,'UTC'))"
    );
    assert_eq!(count(server, &alerts).await, 1, "an incident is told when it arrives, however long ago it was");
    assert_eq!(
        count(server, &format!("FriendlySmokeRecordedIncidentAlertsDuring({window})")).await,
        0,
        "nothing arrived while it went on"
    );
    let provenance = server
        .values(
            format!("SELECT PublicationTimeKnown FROM FriendlySmokeIncidentsDuring({window})"),
            BTreeMap::new(),
            &[("PublicationTimeKnown", "Bool")],
        )
        .await;
    assert_eq!(provenance, vec![vec![json!(false)]]);
    let unknown = server.values(
        "SELECT State,PublicationTimeKnown FROM FriendlySmokeStatusNow(resource='not-observed',max_age_seconds=1800)".into(), BTreeMap::new(), &[("State","String"),("PublicationTimeKnown","Bool")],
    ).await;
    assert_eq!(unknown, vec![vec![json!("unknown-label"), json!(false)]]);
    let new_call = format!("FriendlySmokeNewIncidents(resource='{label}',{arrived})");
    assert_eq!(count(server, &new_call).await, 1);
    let since = output.incidents[0].entry.first_seen_at.datetime().timestamp_nanos_opt().unwrap();
    let goes_on_since = format!("{new_call} WHERE SeenFrom=fromUnixTimestamp64Nano({since})");
    assert_eq!(count(server, &goes_on_since).await, 1);
    for family in ["Findings", "FindingHistory", "Warnings", "Changes"] {
        assert_eq!(count(server,&format!("FriendlySmoke{family}(resource='{label}',from=toDateTime64('2019-01-01',9,'UTC'),until=fromUnixTimestamp64Nano({after}),asof=fromUnixTimestamp64Nano({after}))")).await,1);
    }
    let names = server
        .values(
            format!(
                "SELECT Alias,DatabaseNameKnown,toBool(OutputRowsComplete) AS OutputRowsComplete FROM FriendlySmokeResources(asof=fromUnixTimestamp64Nano({after}))"
            ),
            BTreeMap::new(),
            &[("Alias", "Nullable(String)"), ("DatabaseNameKnown", "Bool"), ("OutputRowsComplete", "Bool")],
        )
        .await;
    assert_eq!(names, vec![vec![json!(output.description.display.connection_alias), json!(false), json!(true)]]);
    let mut replay = output.clone();
    replay.description.recorded_at = (original_time + chrono::Duration::days(7)).to_rfc3339();
    replay.validate().unwrap();
    let mut replay_source = source;
    replay_source.observation = SourceObservation::DerivedDiagnosis(Box::new(replay.description.clone()));
    let replay = Scenario::new(
        server,
        Recovery::capture(
            server.client.destination(),
            catalog.digest(),
            replay_source,
            replay.into_records().collect(),
            6_101,
        ),
    )
    .await;
    let query = "SELECT toString(toUnixTimestamp64Nano(now64(9))) AS Now".into();
    let analyzed_again = server.values(query, BTreeMap::new(), &[("Now", "String")]).await.remove(0).remove(0);
    let analyzed_again = analyzed_again.as_str().unwrap().to_owned();
    replay.complete().await;
    let since = format!(
        "FriendlySmokeNewIncidents(resource='{label}',from=fromUnixTimestamp64Nano({analyzed_again}),until=now64(9,'UTC'),asof=now64(9,'UTC'))"
    );
    assert_eq!(count(server, &since).await, 0, "another analysis of the same read is no news");
    for (sequence, case) in [
        (6_102, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::LaterActive),
        (6_103, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::ConflictingClock),
    ] {
        let (source, output) = crate::capture_fixtures::derived_diagnoses::first_observation_evidence(false, case);
        let scenario = Scenario::new(
            server,
            Recovery::capture(
                server.client.destination(),
                catalog.digest(),
                source,
                output.into_records().collect(),
                sequence,
            ),
        )
        .await;
        scenario.complete().await;
    }
    assert_eq!(count(server,&format!("FriendlySmokeIncidents(resource='{label}',from=toDateTime64('2019-01-01',9,'UTC'),until=fromUnixTimestamp64Nano({after}),asof=fromUnixTimestamp64Nano({after})) WHERE Lifecycle='active' AND Revision=toDecimal128(2,0)")).await,1);
    assert_eq!(
        count(server, &new_call).await,
        0,
        "conflicting original clocks withhold novelty even with a unique later active head"
    );
    assert_eq!(count(server, &since).await, 0, "the conflicting later clock cannot create a fresh alert");
    assert_first_unavailable(server, &label, within_a_week).await;
    let (resolved_source, resolved) = crate::capture_fixtures::derived_diagnoses::unresolved_derived_diagnosis_output();
    assert_eq!(resolved.incidents[0].entry.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(resolved.incidents[0].entry.episode_id, output.incidents[0].entry.episode_id);
    let resolved = Scenario::new(
        server,
        Recovery::capture(
            server.client.destination(),
            catalog.digest(),
            resolved_source,
            resolved.into_records().collect(),
            6_104,
        ),
    )
    .await;
    resolved.complete().await;
    assert_eq!(count(server, &new_call).await, 0);
    assert_eq!(count(server, &format!("FriendlySmokeNewIncidentWindow({arrived})")).await, 0);
    assert_eq!(
        count(server, &format!("FriendlySmokeIncidentWindow({namespace_window}) WHERE Lifecycle='resolved'")).await,
        1
    );

    let told = answers(server, &label, after).await;
    let incident = told.iter().find(|row| row[0] == "incident").unwrap();
    assert_eq!(incident[2..5], [json!("complete"), json!(told.len()), json!(false)], "the last revision counts");
    assert_eq!(count(server, &alerts).await, 0);
    assert_eq!(count(server, &format!("FriendlySmokeIncidentsDuring({window}) WHERE Lifecycle='resolved'")).await, 1);
    let broad = format!(
        "resource='{label}',from=toDateTime64('2019-01-01',9,'UTC'),until=fromUnixTimestamp64Nano({after}),asof=fromUnixTimestamp64Nano({after})"
    );
    assert_eq!(
        server
            .values(
                format!("SELECT count() AS n FROM FriendlySmokeIncidents({broad}) WHERE Lifecycle='resolved'"),
                BTreeMap::new(),
                &[("n", "UInt64")]
            )
            .await[0][0]
            .as_u64(),
        Some(1)
    );
    assert!(count(server, &format!("FriendlySmokeIncidentHistory({broad})")).await >= 2);
    let state=server.values(format!("SELECT State FROM FriendlySmokeStatus(resource='not-observed',asof=fromUnixTimestamp64Nano({after}),max_age_seconds=1800)"),BTreeMap::new(),&[("State","String")]).await;
    assert_eq!(state, vec![vec![json!("unknown-label")]]);
    server.execute(&format!("INSERT INTO CulpritIncidentsV1 SELECT * REPLACE (99 AS RowOrdinal) FROM CulpritIncidentsV1 WHERE RangeId='{}' LIMIT 1",resolved.range.manifest().range_id));
    assert_eq!(count(server, &new_call).await, 0);
    let states=server.values(format!("SELECT State FROM FriendlySmokeStatus(resource='{label}',asof=fromUnixTimestamp64Nano({after}),max_age_seconds=315360000)"),BTreeMap::new(),&[("State","String")]).await;
    assert!(states.iter().any(|row| row[0] == "incomplete-output"));
    let mut reference_label = None;
    for (sequence, case) in [
        (6_105, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::LaterActive),
        (6_106, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::Original),
        (6_107, crate::capture_fixtures::derived_diagnoses::FirstObservationCase::ConflictingReference),
    ] {
        let (source, output) = crate::capture_fixtures::derived_diagnoses::first_observation_evidence(true, case);
        reference_label = Some(output.description.display.connection_alias.replace('\\', "\\\\").replace('\'', "\\'"));
        let scenario = Scenario::new(
            server,
            Recovery::capture(
                server.client.destination(),
                catalog.digest(),
                source,
                output.into_records().collect(),
                sequence,
            ),
        )
        .await;
        scenario.complete().await;
        let selected = reference_label.as_ref().unwrap();
        let call = format!("FriendlySmokeNewIncidents(resource='{selected}',{arrived})");
        match case {
            crate::capture_fixtures::derived_diagnoses::FirstObservationCase::LaterActive => {
                assert_eq!(count(server, &call).await, 0, "a retained later head cannot invent revision1");
                assert_first_unavailable(server, selected, within_a_week).await;
            }
            crate::capture_fixtures::derived_diagnoses::FirstObservationCase::Original => {
                assert_eq!(count(server, &call).await, 1, "one consistent first original establishes recorded novelty");
            }
            _ => {}
        }
    }
    let reference_label = reference_label.unwrap();
    assert_eq!(count(server,&format!("FriendlySmokeIncidents(resource='{reference_label}',from=toDateTime64('2019-01-01',9,'UTC'),until=fromUnixTimestamp64Nano({after}),asof=fromUnixTimestamp64Nano({after})) WHERE Lifecycle='active' AND Revision=toDecimal128(2,0)")).await,1);
    assert_eq!(
        count(server, &format!("FriendlySmokeNewIncidents(resource='{reference_label}',{arrived})")).await,
        0,
        "conflicting first receipts cannot be collapsed into a known onset"
    );
    assert_first_unavailable(server, &reference_label, within_a_week).await;
    super::analyses::assert_shown_once(server, catalog, &output.description).await;
    super::analyses::assert_found_in_their_hours(server, catalog, &output.description).await;
}
