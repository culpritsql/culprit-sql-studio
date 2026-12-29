//! Several versions of the rules analyzed the same incident. The views show each revision once.
use super::*;
use crate::capture_fixtures::{
    analyses_of_a_revision::{CASES, Case, Shown},
    derived_diagnoses::{
        WINDOWS_WITH_HOURS, analyses_of_a_revision, hidden_rules, hours_read_late, recorded_on, rules_version,
    },
    window::window,
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

pub(super) async fn assert_shown_once(
    emulator: &Arc<Emulator>,
    catalog: &SchemaCatalog,
    current: &DerivedDiagnosisDescription,
) {
    let (first, until) = (recorded_on(0).to_rfc3339(), recorded_on(8).to_rfc3339());
    let mut sequence = 6_200;
    // Each case has a database of its own, so all of them can be there before the first question.
    let mut labels = Vec::new();
    for case in CASES {
        let (label, analyses) = analyses_of_a_revision(case, current);
        labels.push(serde_json::to_string(&label).unwrap());
        for (source, output) in analyses {
            sequence += 1;
            let rows = output.into_records().collect();
            let capture = Recovery::capture("adx:test", catalog.digest(), source, rows, sequence);
            let scenario = Scenario::new(capture, emulator.clone()).await;
            scenario.dispatch(emulator).await;
            scenario.publish(emulator).await;
        }
    }
    join_all(CASES.iter().zip(&labels).map(async |(case, label)| {
        let everything = format!("{label},datetime(2019),datetime({until}),datetime({until})");
        tokio::join!(
            assert_view(emulator, case, "Incidents", &everything, &first, &case.shown[case.shown.len() - 1..], current),
            assert_view(emulator, case, "IncidentHistory", &everything, &first, case.shown, current),
            assert_answer(emulator, case, &everything, current)
        )
    }))
    .await;
}

async fn assert_view(
    emulator: &Emulator,
    case: &Case,
    view: &str,
    everything: &str,
    first: &str,
    shown: &[Shown],
    current: &DerivedDiagnosisDescription,
) {
    let query = format!(
        "FriendlySmoke{view}({everything}) | project Revision=tolong(Revision),RulesVersion,Day=datetime_diff('day',InterpretationRecordedAt,datetime({first})),ConfiguredRules,OtherAnalyses,OtherRules=strcat_array(array_sort_asc(OtherRulesVersions),',') | sort by Revision asc"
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

async fn assert_answer(emulator: &Emulator, case: &Case, everything: &str, current: &DerivedDiagnosisDescription) {
    let query = format!(
        "FriendlySmokeAnswersAt({everything}) | where Kind == 'incident' | project State,ConfiguredRules,Readings=tolong(Readings)"
    );
    let columns = [("State", "string"), ("ConfiguredRules", "bool"), ("Readings", "long")];
    let columns = columns.map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() });
    let configured = rules_version(case.shown[case.shown.len() - 1].rules, current) == current.rules_version;
    let expected = vec![vec![json!("complete"), json!(configured), json!(case.shown.len())]];
    assert_eq!(emulator.values(query, BTreeMap::new(), columns.into()).await, expected, "{}", case.name);
}

/// The same finding in two hours of one day, both read late. A window has the hours that belong to it, wherever the read
/// was. An incident belongs to the windows between its first and its last poll, whichever hour its analysis was about.
pub(super) async fn assert_found_in_their_hours(
    emulator: &Arc<Emulator>,
    catalog: &SchemaCatalog,
    current: &DerivedDiagnosisDescription,
) {
    let (label, analyses) = hours_read_late(current);
    for ((source, output), sequence) in analyses.into_iter().zip(6_300..) {
        let rows = output.into_records().collect();
        let scenario =
            Scenario::new(Recovery::capture("adx:test", catalog.digest(), source, rows, sequence), emulator.clone())
                .await;
        scenario.dispatch(emulator).await;
        scenario.publish(emulator).await;
    }
    let long = |name: &str| Column { column_name: name.into(), column_type: "long".into() };
    let as_of = "datetime(2020-01-09)";
    join_all(WINDOWS_WITH_HOURS.into_iter().map(async |([from, until], hours, has_incident)| {
        let asked = window(from, until);
        let times = format!("datetime({}),datetime({}),{as_of}", asked.from, asked.until);
        let query = format!(
            "let Read=toscalar(FriendlySmokeAnswersAt('{label}',{times}) | where Kind == 'finding' | summarize sum(tolong(Readings)));let Seen=toscalar(FriendlySmokeIncidents('{label}',{times}) | count);FriendlySmokeFindingHistory('{label}',{times}) | summarize Hours=count() | extend Readings=coalesce(Read,long(0)),Incidents=coalesce(Seen,long(0))"
        );
        let columns = vec![long("Hours"), long("Readings"), long("Incidents")];
        let found = emulator.values(query, BTreeMap::new(), columns).await;
        let expected = [hours, hours, u64::from(has_incident)].map(|count| json!(count));
        assert_eq!(found, [expected], "from {from} to {until}");
    }))
    .await;
    let whole = window(0, 48);
    let query = format!(
        "FriendlySmokeWarnings('{label}',datetime({}),datetime({}),{as_of}) | project Days=tolong(FoundOnDays),Since=tolong(hourofday(FoundSince))",
        whole.from, whole.until
    );
    let days = emulator.values(query, BTreeMap::new(), vec![long("Days"), long("Since")]).await;
    assert_eq!(days, [[json!(1), json!(6)]], "the last hour of a day ends at midnight and still belongs to that day");
}
