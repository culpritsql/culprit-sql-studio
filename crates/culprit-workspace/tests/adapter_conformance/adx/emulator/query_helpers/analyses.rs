//! Several versions of the rules analyzed the same incident. The views show each revision once.
use super::*;
use crate::capture_fixtures::{
    analyses_of_a_revision::CASES,
    derived_diagnoses::{analyses_of_a_revision, hidden_rules, recorded_on, rules_version},
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

pub(super) async fn assert_shown_once(
    emulator: &Arc<Emulator>,
    catalog: &SchemaCatalog,
    current: &DerivedDiagnosisDescription,
) {
    let (first, until) = (recorded_on(0).to_rfc3339(), recorded_on(8).to_rfc3339());
    let mut sequence = 6_200;
    for case in CASES {
        let (label, analyses) = analyses_of_a_revision(case, current);
        let label = serde_json::to_string(&label).unwrap();
        for (source, output) in analyses {
            sequence += 1;
            let rows = output.into_records().collect();
            let capture = Recovery::capture("adx:test", catalog.digest(), source, rows, sequence);
            let scenario = Scenario::new(capture, emulator.clone()).await;
            scenario.dispatch(emulator).await;
            scenario.publish(emulator).await;
        }
        for (view, shown) in [("Incidents", &case.shown[case.shown.len() - 1..]), ("IncidentHistory", case.shown)] {
            let query = format!(
                "FriendlySmoke{view}({label},datetime(2019),datetime({until}),datetime({until})) | project Revision=tolong(Revision),RulesVersion,Day=datetime_diff('day',InterpretationRecordedAt,datetime({first})),ConfiguredRules,OtherAnalyses,OtherRules=strcat_array(array_sort_asc(OtherRulesVersions),',') | sort by Revision asc"
            );
            let columns = [
                ("Revision", "long"),
                ("RulesVersion", "string"),
                ("Day", "long"),
                ("ConfiguredRules", "bool"),
                ("OtherAnalyses", "long"),
                ("OtherRules", "string"),
            ];
            let columns = columns.map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() });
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
            let found = emulator.values(query, BTreeMap::new(), columns.into()).await;
            assert_eq!(found, expected, "{view}: {}", case.name);
        }
        let query = format!(
            "FriendlySmokeAnswersAt({label},datetime(2019),datetime({until}),datetime({until})) | where Kind == 'incident' | project State,ConfiguredRules,Readings=tolong(Readings)"
        );
        let columns = [("State", "string"), ("ConfiguredRules", "bool"), ("Readings", "long")];
        let columns = columns.map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() });
        let configured = rules_version(case.shown[case.shown.len() - 1].rules, current) == current.rules_version;
        let expected = vec![vec![json!("complete"), json!(configured), json!(case.shown.len())]];
        assert_eq!(emulator.values(query, BTreeMap::new(), columns.into()).await, expected, "{}", case.name);
    }
}
