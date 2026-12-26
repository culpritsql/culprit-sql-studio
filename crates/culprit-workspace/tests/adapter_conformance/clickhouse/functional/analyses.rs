//! Several versions of the rules analyzed the same incident. The views show each revision once.
use super::{Recovery, Scenario, SchemaCatalog, Server};
use crate::capture_fixtures::{
    analyses_of_a_revision::CASES,
    derived_diagnoses::{analyses_of_a_revision, hidden_rules, recorded_on, rules_version},
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;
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
        for (view, shown) in [("Incidents", &case.shown[case.shown.len() - 1..]), ("IncidentHistory", case.shown)] {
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
        }
        let query = format!(
            "SELECT State,ConfiguredRules,toUInt64(Readings) AS Readings FROM FriendlySmokeAnswersAt(resource='{label}',window_from=toDateTime64('2019-01-01',9,'UTC'),window_until=fromUnixTimestamp64Nano({until}),asof=fromUnixTimestamp64Nano({until})) WHERE Kind='incident'"
        );
        let columns = [("State", "String"), ("ConfiguredRules", "Bool"), ("Readings", "UInt64")];
        let configured = rules_version(case.shown[case.shown.len() - 1].rules, current) == current.rules_version;
        let expected = vec![vec![json!("complete"), json!(configured), json!(case.shown.len())]];
        assert_eq!(server.values(query, BTreeMap::new(), &columns).await, expected, "{}", case.name);
    }
}
