//! Several versions of the rules analyzed the same incident. The views show each revision once.
use super::{Recovery, Scenario, SchemaCatalog, Server};
use crate::capture_fixtures::{
    analyses_of_a_revision::CASES,
    derived_diagnoses::{
        WINDOWS_WITH_HOURS, analyses_of_a_revision, hidden_rules, hours_read_late, recorded_on, rules_version,
    },
    window::window,
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;
use futures_util::future::join_all;
use serde_json::json;
use std::collections::BTreeMap;

pub(super) async fn assert_shown_once(server: &Server, catalog: &SchemaCatalog, current: &DerivedDiagnosisDescription) {
    let (first, until) = (recorded_on(0).timestamp_nanos_opt().unwrap(), recorded_on(8).timestamp_nanos_opt().unwrap());
    let mut sequence = 6_200;
    for case in CASES {
        let (label, analyses) = analyses_of_a_revision(case, current);
        for (source, output) in analyses {
            sequence += 1;
            let rows = output.into_records().collect();
            let capture = Recovery::capture(server.client.destination(), catalog.digest(), source, rows, sequence);
            Scenario::new(server, capture).await.complete().await;
        }
        let views = [("Incidents", &case.shown[case.shown.len() - 1..]), ("IncidentHistory", case.shown)];
        let views = views.map(async |(view, shown)| {
            let query = format!(
                "SELECT toUInt64(Revision) AS Revision,RulesVersion,toUInt64(dateDiff('day',fromUnixTimestamp64Nano({first}),InterpretationRecordedAt)) AS Day,ConfiguredRules,OtherAnalyses,arrayStringConcat(arraySort(OtherRulesVersions),',') AS OtherRules FROM FriendlySmoke{view}(resource='{label}',from=toDateTime64('2019-01-01',9,'UTC'),until=fromUnixTimestamp64Nano({until}),asof=fromUnixTimestamp64Nano({until})) ORDER BY Revision"
            );
            let columns = [
                ("Revision", "UInt64"),
                ("RulesVersion", "String"),
                ("Day", "UInt64"),
                ("ConfiguredRules", "Bool"),
                ("OtherAnalyses", "UInt64"),
                ("OtherRules", "String"),
            ];
            let expected = shown.iter().map(|shown| {
                let rules = rules_version(shown.rules, current);
                let configured = rules == current.rules_version;
                let hidden = hidden_rules(case, shown);
                vec![
                    json!(shown.revision),
                    json!(rules),
                    json!(shown.day),
                    json!(configured),
                    json!(shown.other_analyses),
                    json!(hidden),
                ]
            });
            let expected = expected.collect::<Vec<_>>();
            assert_eq!(server.values(query, BTreeMap::new(), &columns).await, expected, "{view}: {}", case.name);
        });
        let query = format!(
            "SELECT State,ConfiguredRules,toUInt64(Readings) AS Readings FROM FriendlySmokeAnswersAt(resource='{label}',window_from=toDateTime64('2019-01-01',9,'UTC'),window_until=fromUnixTimestamp64Nano({until}),asof=fromUnixTimestamp64Nano({until})) WHERE Kind='incident'"
        );
        let columns = [("State", "String"), ("ConfiguredRules", "Bool"), ("Readings", "UInt64")];
        let configured = rules_version(case.shown[case.shown.len() - 1].rules, current) == current.rules_version;
        let expected = vec![vec![json!("complete"), json!(configured), json!(case.shown.len())]];
        let answers =
            async { assert_eq!(server.values(query, BTreeMap::new(), &columns).await, expected, "{}", case.name) };
        tokio::join!(join_all(views), answers);
    }
}

/// The same finding in two hours of one day, both read late. A window has the hours that belong to it, wherever the read
/// was. An incident belongs to the windows between its first and its last poll, whichever hour its analysis was about.
pub(super) async fn assert_found_in_their_hours(
    server: &Server,
    catalog: &SchemaCatalog,
    current: &DerivedDiagnosisDescription,
) {
    let (label, analyses) = hours_read_late(current);
    for ((source, output), sequence) in analyses.into_iter().zip(6_300..) {
        let rows = output.into_records().collect();
        let capture = Recovery::capture(server.client.destination(), catalog.digest(), source, rows, sequence);
        Scenario::new(server, capture).await.complete().await;
    }
    let time = |at: &str| format!("toDateTime64('{}',9,'UTC')", at.trim_end_matches('Z').replace('T', " "));
    let as_of = time("2020-01-09T00:00:00Z");
    let windows = WINDOWS_WITH_HOURS.into_iter().map(async |([from, until], hours, has_incident)| {
        let asked = window(from, until);
        let (from_time, until_time) = (time(&asked.from), time(&asked.until));
        let query = format!(
            "SELECT count() AS Hours,assumeNotNull((SELECT sum(Readings) FROM FriendlySmokeAnswersAt(resource='{label}',window_from={from_time},window_until={until_time},asof={as_of}) WHERE Kind='finding')) AS Readings,assumeNotNull((SELECT count() FROM FriendlySmokeIncidents(resource='{label}',from={from_time},until={until_time},asof={as_of}))) AS Incidents FROM FriendlySmokeFindingHistory(resource='{label}',from={from_time},until={until_time},asof={as_of})"
        );
        let columns = [("Hours", "UInt64"), ("Readings", "UInt64"), ("Incidents", "UInt64")];
        let found = server.values(query, BTreeMap::new(), &columns).await;
        let expected = [hours, hours, u64::from(has_incident)].map(|count| json!(count));
        assert_eq!(found, [expected], "from {from} to {until}");
    });
    join_all(windows).await;
    let whole = window(0, 48);
    let query = format!(
        "SELECT toUInt64(FoundOnDays) AS Days,toUInt64(toHour(FoundSince,'UTC')) AS Since FROM FriendlySmokeWarnings(resource='{label}',from={},until={},asof={as_of})",
        time(&whole.from),
        time(&whole.until)
    );
    let days = server.values(query, BTreeMap::new(), &[("Days", "UInt64"), ("Since", "UInt64")]).await;
    assert_eq!(days, [[json!(1), json!(6)]], "the last hour of a day ends at midnight and still belongs to that day");
}
