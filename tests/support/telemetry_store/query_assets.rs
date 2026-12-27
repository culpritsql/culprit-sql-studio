//! What the installed queries promise in every telemetry store. A store includes this file in the tests of its
//! `query_assets` and says in `STORE` how its own dashboards and language write things.
use super::{STORE, configured};
use crate::catalog::SchemaCatalog;
use culprit_evidence::{
    analytical::{
        arrivals::{BOTH_TIMES_AFTER_SECONDS, NEWS_HOURS},
        query_helpers::{
            QueryHelperBinding,
            operators::{
                HELD_BACK_INCIDENT, INCIDENT_LABELS, LATE_LABELS, NAMED_INCIDENT, OTHER_INCIDENTS,
                OperatorDeploymentAssets,
            },
        },
        ranked_answers::{
            JUDGED_LAST_FIRST, MOST_ANSWERS, MOST_NEW_CASES, NEWEST_FIRST, OPEN_WITHOUT_NEWS_DAYS, WORST_FIRST,
        },
        source_rhythm,
    },
    delivery::contract::Contract,
};
use culprit_model::ComponentVersion;
use serde_json::Value;

pub(super) struct Store {
    /// The plug-in that Grafana reads the store with.
    pub(super) datasource: &'static str,
    /// What a panel sets so that Grafana runs the query as written and shows a table.
    pub(super) target: &'static [(&'static str, &'static str)],
    /// The field of a panel that holds the query.
    pub(super) query: &'static str,
    /// The language of the code blocks in the guide.
    pub(super) language: &'static str,
    /// What stands before and after the number of seconds in "so many seconds ago".
    pub(super) seconds_ago: (&'static str, &'static str),
}

pub(super) fn binding() -> QueryHelperBinding {
    let catalog = SchemaCatalog::new().unwrap();
    let contract =
        Contract::new("pipeline".into(), "shard".into(), "warehouse".into(), catalog.digest().into()).unwrap();
    QueryHelperBinding::new(
        culprit_evidence::analytical::query_helpers::QueryHelperPolicy {
            name: "Pilot".into(),
            analyzer: ComponentVersion::package("culprit-checks", "1", Some("build-1")),
            rules_version: "rules-2".into(),
            history_from: "2019-01-01T00:00:00Z".into(),
            regression_checks: vec![culprit_model::CheckId::parse("slower").unwrap()],
        },
        &contract,
        &"b".repeat(64),
    )
    .unwrap()
}

fn definition<'a>(commands: &'a [String], name: &str) -> &'a String {
    let (function, view) = (format!("function {name}("), format!("VIEW {name} "));
    commands.iter().find(|command| command.contains(&function) || command.contains(&view)).unwrap()
}

/// Each alarm that ships, with the group that says how often it is asked.
fn alarms(assets: &OperatorDeploymentAssets) -> Vec<(&Value, &Value)> {
    let groups = assets.alerts["groups"].as_array().unwrap();
    groups.iter().flat_map(|group| group["rules"].as_array().unwrap().iter().map(move |rule| (group, rule))).collect()
}

fn installed_name(command: &str) -> &str {
    let start = [" function ", " VIEW "].into_iter().find_map(|kind| command.split_once(kind)).unwrap().1;
    start.split(['(', ' ']).next().unwrap()
}

/// A store takes one statement at a time.
#[test]
fn each_command_installs_one_thing() {
    for command in configured(binding()).unwrap().commands {
        let begun = |line: &str| line.starts_with("CREATE ") || line.starts_with(".create");
        assert!(begun(&command) && command.lines().filter(|line| begun(line)).count() == 1, "{command}");
    }
}

#[test]
fn friendly_helpers_keep_publication_membership_and_closed_namespace_binding_for_all_three_gold_families() {
    let b = binding();
    let assets = configured(b.clone()).unwrap();
    let text = assets.commands.join("\n");
    assert!(text.contains(&b.contract_id) && text.contains(&b.recovery_store_id) && text.contains(&b.schema_digest));
    for (view, table) in [
        ("PilotFindingRows", "CulpritFindingsV1"),
        ("PilotChangeRows", "CulpritChangesV1"),
        ("PilotChosenFindings", "CulpritFindingsV1"),
        ("PilotChosenDeadlocks", "CulpritDeadlocksV1"),
    ] {
        let rows = definition(&assets.commands, view);
        for guard in [
            table,
            "PublishedManifest",
            "PublishedSchema",
            "PublishedEpoch",
            "PublishedSequence",
            "PublishedReferencesComplete",
            "ExpectedRows",
            "RowOrdinal",
        ] {
            assert!(rows.contains(guard), "{view}: {guard}");
        }
    }
    for forbidden in ["skipvalidation", "COUNT(DISTINCT Query", "argMax(", "CREATE TABLE", ".create table"] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
    let clocks = assets.commands.iter().filter(|command| command.contains("ingestion_time()"));
    assert!(clocks.into_iter().all(|command| command.contains("function PilotArrivals(")), "one place reads the clock");
    assert!(!text.contains('$'));
    assert!(assets.commands.iter().all(|command| assets.script.contains(command)));
    assert!(
        assets
            .examples
            .iter()
            .any(|example| example.name == "fleet-summary" && example.query.contains("PilotFleetSummary("))
    );
    assert!(assets.examples.iter().any(|example| example.name == "new-high-findings-alert-window"
        && example.query.contains("PilotNewHighFindingsDuring(")));
    assert!(assets.examples.iter().any(|example| example.name == "new-regressions-alert-window"
        && example.query.contains("PilotNewRegressionsDuring(")));
    assert!(
        assets
            .examples
            .iter()
            // Nothing is installed yet for a stand-alone query, so it has to name the binding itself.
            .filter(|example| !example.name.ends_with("-standalone"))
            .all(|example| !example.query.contains(&b.contract_id) && !example.query.contains(&b.recovery_store_id))
    );
    let mut foreign = b;
    foreign.schema_digest = "f".repeat(64);
    assert!(configured(foreign).is_err());
}

#[test]
fn episode_heads_precede_window_and_rules_selection_and_alerts_show_the_latest_state_of_what_arrived_first() {
    let assets = configured(binding()).unwrap();
    let text = assets.commands.join("\n");
    let basis = text.find("PilotHeadBasis").unwrap();
    let heads = text.find("PilotHeads").unwrap();
    let incidents = text.find("PilotIncidents").unwrap();
    assert!(basis < heads && heads < incidents);
    assert!(
        !text[basis..heads].contains("rules-2"),
        "newer resolved revisions cannot be hidden by pinning an older interpreter first"
    );
    let alert = definition(&assets.commands, "PilotNewIncidentWindow");
    assert!(
        alert.contains("PilotNewPublications(") && alert.contains("PilotConsistentOriginal"),
        "what arrived, and how it is now"
    );
    assert!(!alert.contains("InputReadComplete"), "an incident is told at once, whatever else was missing");
    // An alert says since when an incident goes on, or until when it did. Only what was over in a moment gets too old.
    assert!(alert.contains("HappenedAt") && alert.contains(&NEWS_HOURS.to_string()));
    for told in ["SeenFrom", "SeenUntil", "IsOpen"] {
        assert_eq!(alert.matches(told).count(), 1, "nothing is selected by {told}");
    }
    assert!(
        text.contains("OutputRowsComplete") && text.contains("LastIncompleteAt") && text.contains("incomplete-output")
    );
    assert!(
        text.contains("ambiguous-label")
            && text.contains("unknown-label")
            && text.contains("head-interpretation-unavailable")
            && text.contains("stale")
    );
    for field in [
        "VictimSummary",
        "Participants",
        "WaitEdges",
        "SharedWaits",
        "ResponsibleParts",
        "Headline",
        "Claims",
        "DeveloperAction",
        "Verification",
    ] {
        assert!(text.contains(field));
    }
    assert!(!text.contains("target.identity.database"));
    let names = definition(&assets.commands, "PilotResources");
    assert!(names.contains("ConnectionAlias") && !text.contains("connection_alias"), "names are columns");
}

/// An alert that goes by the time of an event misses what is delivered after an outage. One that goes by the time of an
/// analysis raises everything again after each update. One that goes by the first analysis of a read misses what only a
/// later one can see. So each asks for the first arrival of the incident, the finding or the deadlock itself.
#[test]
fn every_alert_asks_for_the_first_arrival_of_the_case_itself() {
    let assets = configured(binding()).unwrap();
    let publications = definition(&assets.commands, "PilotNewPublications");
    assert!(publications.contains("ArrivedAt") && !publications.contains("CollectedUntil <"), "however late it is");
    // A copy that contradicts another one and an analysis with rows missing are shown nowhere, so they are no arrival.
    // Only the rows that the views show say when a case arrived, and only those of the ranges that can have it are read.
    let first = definition(&assets.commands, "PilotFirstArrivals");
    assert!(first.contains("FirstArrivedAt") && first.contains("min(ArrivedAt)"));
    for (name, shown, table, identity) in [
        (
            "PilotNewIncidentWindow",
            "PilotEpisodeRows(",
            "CulpritIncidentsV1",
            ["EpisodeId", "TargetId", "OriginalScopeId", "ControllerVersion"],
        ),
        (
            "PilotNewFindings",
            "PilotChosenFindings(",
            "CulpritFindingsV1",
            ["ResourceId", "CaseId", "Severity", "JudgedReadUntil"],
        ),
        (
            "PilotNewDeadlocks",
            "PilotChosenDeadlocks(",
            "CulpritDeadlocksV1",
            ["ResourceId", "SourceId", "EventPosition", "EventAt"],
        ),
    ] {
        let first = definition(&assets.commands, name);
        assert!(first.contains("PilotNewPublications("), "{name} starts from what arrived");
        assert!(first.contains(table), "{name} finds in the table itself which ranges can have the case");
        assert!(first.contains(shown) && first.contains("PilotFirstArrivals"), "{name} counts only what is shown");
        for column in identity {
            assert!(first.matches(column).count() >= 2, "{name} finds an earlier copy by {column}");
        }
        // The preferred rules can choose the displayed finding. The lookup of earlier copies
        // must include every version, or an upgrade would announce the same case again.
        let earlier = if name == "PilotNewFindings" {
            first.split_once("Copies").expect("the lookup of previously delivered findings").1
        } else {
            first
        };
        assert!(!earlier.contains("rules-2"), "{name}: a copy by other rules is one too");
    }
    let findings = definition(&assets.commands, "PilotNewFindings");
    let mildest_first = findings.replace('\'', "\"").contains(r#""low","medium","high""#);
    assert!(mildest_first, "a severity that rises is news");
    for old_is_no_news in ["PilotNewFindings", "PilotNewDeadlocks"] {
        assert!(definition(&assets.commands, old_is_no_news).contains(&NEWS_HOURS.to_string()), "{old_is_no_news}");
    }
    let most = format!("Rank<={MOST_NEW_CASES}");
    for (name, from) in [
        ("PilotNewIncidents", "PilotNewIncidentWindow("),
        ("PilotNewHighFindings", "PilotNewFindings("),
        ("PilotNewRegressions", "PilotNewFindings("),
    ] {
        let alert = definition(&assets.commands, name);
        assert!(alert.contains(from), "{name}");
        let told = alert.replace(' ', "");
        assert!(told.contains(&most) && told.contains("Cases"), "{name} tells the worst and how many there are");
    }
}

/// 24 analyses of one day find the same missing index 24 times. That's one thing to do.
#[test]
fn a_cause_is_listed_and_counted_once_and_its_history_has_every_row() {
    let assets = configured(binding()).unwrap();
    let findings = definition(&assets.commands, "PilotFindings");
    assert!(findings.contains("PilotFindingHistory(") && findings.contains(JUDGED_LAST_FIRST));
    let alerts = definition(&assets.commands, "PilotNewFindings");
    assert!(alerts.contains("PilotAnalysisReads(") && alerts.contains("AlertReads"));
    assert!(alerts.contains("Overruled") && alerts.contains("PilotChosenFindings("));
    assert!(!alerts.contains("PilotCountingFindings("), "a future analysis must not erase a past alert");
    // Somebody who hears of a cause reads its worst reading, as the answers show it.
    for (name, condition) in [("PilotNewHighFindings", "Severity"), ("PilotNewRegressions", "CheckId")] {
        let alert = definition(&assets.commands, name);
        let (condition, worst) = (alert.find(condition).unwrap(), alert.find(NEWEST_FIRST).unwrap());
        assert!(condition < worst, "{name} filters before it takes one row of a cause");
    }
    assert!(!definition(&assets.commands, "PilotFindingHistory").contains("CaseId"));
    assert!(definition(&assets.commands, "PilotFindingWindow").contains("CaseId"));
    assert_eq!(definition(&assets.commands, "PilotFleetSummary").matches("CaseId").count(), 2);
    let panels = assets.operator.dashboard["panels"].as_array().unwrap();
    assert!(panels[5]["targets"][0][STORE.query].as_str().unwrap().contains("CaseId"));
}

/// Somebody who looks once a week sees since when it is so, and whether it still is.
#[test]
fn an_early_warning_is_one_row_with_the_days_on_which_it_was_found() {
    let assets = configured(binding()).unwrap();
    let warnings = definition(&assets.commands, "PilotWarnings");
    assert!(warnings.contains("PilotFindingHistory("), "it counts the days before it takes the newest row");
    for column in ["Outlook", "FoundSince", "FoundOnDays", "StillFound"] {
        assert!(warnings.contains(column), "{column}");
    }
    assert!(warnings.contains("ConclusiveChecks"), "only a check that could look can say that it's gone");
    assert!(!warnings.contains("finding_evaluations"), "which checks could is decided before the analysis is saved");
    assert!(definition(&assets.commands, "PilotFindingWindow").contains("Outlook"));
    let during = assets.examples.iter().find(|example| example.name == "warning-window").unwrap();
    assert!(during.query.contains("PilotWarningsDuring("));
}

#[test]
fn configured_rules_are_literal_values_and_never_identifiers_or_a_lexical_latest_policy() {
    let mut b = binding();
    b.policy.rules_version = "rules-2'\"\\value".into();
    let assets = configured(b).unwrap();
    let text = assets.commands.join("\n");
    assert!(!text.contains("max(RulesVersion)") && !text.contains("max(Analyzer)"));
    assert!(text.contains("rules-2"));
    let mut b = binding();
    b.policy.name = "Pilot);DROP".into();
    assert!(configured(b).is_err());
}

#[test]
fn operator_imports_are_bound_paused_and_keep_data_quality_separate_from_recorded_event_novelty() {
    let assets = configured(binding()).unwrap();
    let dashboard = &assets.operator.dashboard;
    assert_eq!(dashboard["timezone"], "utc");
    assert_eq!(dashboard["__inputs"][0]["pluginId"], STORE.datasource);
    assert_eq!(dashboard["panels"].as_array().unwrap().len(), 8);
    assert!(
        dashboard["templating"]["list"].as_array().unwrap().is_empty(),
        "untrusted alias text is not interpolated into SQL"
    );
    let text = serde_json::to_string(dashboard).unwrap();
    assert!(text.contains("Victim") || text.contains("incident"));
    for panel in dashboard["panels"].as_array().unwrap() {
        assert_eq!(panel["type"], "table");
        for (setting, value) in STORE.target {
            assert_eq!(panel["targets"][0][setting], *value);
        }
        assert_eq!(panel["fieldConfig"]["defaults"]["custom"]["filterable"], true);
        assert!(panel["description"].as_str().unwrap().contains("501"));
    }
    let rules = alarms(&assets.operator).into_iter().map(|(_, rule)| rule).collect::<Vec<_>>();
    assert_eq!(rules.len(), 2);
    for rule in &rules {
        assert_eq!(rule["isPaused"], true);
        assert!(rule["panelId"].as_u64().is_some_and(|id| (1..=8).contains(&id)));
        assert_eq!(rule["execErrState"], "Error");
        assert_eq!(rule["data"][0]["datasourceUid"], "REPLACE_WITH_EXISTING_DATASOURCE_UID");
        assert_eq!(rule["data"].as_array().unwrap().len(), 2, "numeric table rows go directly to a threshold");
        assert_eq!(rule["data"][1]["model"]["expression"], "A");
        assert!(rule["uid"].as_str().unwrap().len() <= 40);
        let labels = serde_json::to_string(&rule["labels"]).unwrap();
        assert!(!labels.contains("rules-2") && !labels.contains("Revision") && !labels.contains("Title"));
    }
    assert_eq!(rules[0]["noDataState"], "OK");
    assert_eq!(rules[1]["noDataState"], "Alerting");
}

#[test]
fn operator_namespace_queries_keep_exact_source_populations_and_do_not_promote_empty_gold_to_fresh_collection() {
    let assets = configured(binding()).unwrap();
    let collection = definition(&assets.commands, "PilotCollectionStatus");
    for identity in [
        "ResourceId",
        "SourceId",
        "LogicalSourceId",
        "CollectedUntil",
        "ReferenceCoverage",
        "SourceCoverage",
        "PublicationTimeKnown",
        "ConfiguredFleetKnown",
    ] {
        assert!(collection.contains(identity), "{identity}");
    }
    let newest = definition(&assets.commands, "PilotNewestReads");
    for local in source_rhythm::LOCAL_SOURCES {
        assert!(newest.contains(local), "what Culprit writes itself is no read of a database: {local}");
    }
    assert!(collection.contains("PilotNewestReads("));
    assert!(!collection.contains("Header.recorded_at") && !collection.contains("'recorded_at'"));
    let status = definition(&assets.commands, "PilotStatusRows");
    assert!(status.contains("ResourceId") && status.contains("PilotIncidentCounts("));
    for state in [
        "unknown-clock",
        "stale",
        "incomplete-output",
        "partial",
        "head-interpretation-unavailable",
        "first-observation-unavailable",
    ] {
        assert!(status.contains(state));
    }
    assert!(
        status.contains("JudgedReadUntil"),
        "how old a judgement is goes by its read, and not by the hour it is about"
    );
    let native = definition(&assets.commands, "CulpritDeadlocksV1NamespaceRows");
    assert!(native.contains("HeadEpoch") && native.contains("HeadSequence") && native.contains("HeadVersion"));
    let events = definition(&assets.commands, "PilotDeadlockWindow");
    assert!(events.contains("EventAt") && events.contains("ResourceKind") && events.contains("LogicalSourceId"));
    assert!(
        !events.contains("Participants") && !events.contains("AttributionStatus"),
        "native counts are not query attribution"
    );
}

#[test]
fn operator_queries_have_one_numeric_alert_value_stable_native_labels_and_explicit_limit_errors() {
    let assets = configured(binding()).unwrap();
    let panels = assets.operator.dashboard["panels"].as_array().unwrap();
    for panel in panels {
        let query = panel["targets"][0][STORE.query].as_str().unwrap();
        assert!(query.contains("501"));
        assert!(!query.contains("ingestion_time") && !query.contains("NativeFirstSeenAt"));
    }
    let findings = panels[5]["targets"][0][STORE.query].as_str().unwrap();
    assert!(findings.contains("high") && findings.contains("needs-attention") && findings.contains("Inactive"));
    assert!(!findings.contains("critical"));
    let rules = alarms(&assets.operator).into_iter().map(|(_, rule)| rule).collect::<Vec<_>>();
    let incident = rules[0]["data"][0]["model"][STORE.query].as_str().unwrap();
    assert!(
        incident.contains("PilotNewIncidentWindow(")
            && incident.contains("EpisodeId")
            && incident.contains("ControllerVersion")
    );
    for field in [
        "Title",
        "Revision",
        "RulesVersion",
        "FirstRecordedObservation",
        "NativeFirstSeenAt",
        "InterpretationRecordedAt",
        "take ",
        "LIMIT ",
    ] {
        assert!(!incident.contains(field), "{field} must not turn into a new alert identity or hide omitted instances");
    }
    for label in INCIDENT_LABELS.into_iter().chain(["Kind", NAMED_INCIDENT, OTHER_INCIDENTS]) {
        assert!(incident.contains(label), "{label}");
    }
    assert!(incident.contains(&MOST_NEW_CASES.to_string()), "after an outage the worst come first");
    for label in LATE_LABELS.into_iter().chain([&*BOTH_TIMES_AFTER_SECONDS.to_string()]) {
        assert!(incident.contains(label), "whoever is called knows since when it goes on and when it arrived: {label}");
    }
    assert!(!rules.iter().any(|rule| rule.to_string().contains("Deadlock")), "a deadlock is an incident, told once");
    let availability = rules[1]["data"][0]["model"][STORE.query].as_str().unwrap();
    for state in ["namespace-unavailable", "acquisition-unavailable", "diagnosis-unavailable", "stale"] {
        assert!(availability.contains(state));
    }
    for told in ["PilotHeldBackIncidents(", HELD_BACK_INCIDENT, "Incident", "EpisodeId", "ConnectionAlias"] {
        assert!(availability.contains(told), "an incident that can't be told has an alarm that names it: {told}");
    }
    let held_back = assets.examples.iter().find(|example| example.name == "held-back-incidents").unwrap();
    assert!(held_back.query.contains("PilotHeldBackIncidents(") && held_back.query.contains(&NEWS_HOURS.to_string()));
    let shown =
        [definition(&assets.commands, "PilotStatusRows"), definition(&assets.commands, "PilotCollectionStatus")];
    for asks in shown.map(String::as_str).into_iter().chain([availability]) {
        assert!(asks.contains("PilotSourceStates("), "the tables and the alarm know a late read by one rule");
    }
    let rule = definition(&assets.commands, "PilotSourceStates");
    for number in [source_rhythm::LATE_AFTER, source_rhythm::LONGEST_DISTANCE_SECONDS, source_rhythm::UNREAD_AFTER_DAYS]
    {
        assert!(rule.contains(&number.to_string()), "{number}");
    }
    for rule in rules {
        let query = rule["data"][0]["model"][STORE.query].as_str().unwrap();
        assert!(query.contains("10000") && query.contains("8388608"));
    }
}

/// What one row of the common read says, in this order, whether an incident or a finding tells it.
const ANSWER: [&str; 38] = [
    "Rank",
    "Cases",
    "Kind",
    "CaseId",
    "State",
    "IsOpen",
    "Title",
    "Headline",
    "Summary",
    "Sql",
    "SqlKind",
    "QueryIds",
    "PlanIds",
    "AttributionStatus",
    "Confidence",
    "ConfidenceReasons",
    "Score",
    "Shares",
    "SharesOverDay",
    "Waiting",
    "Claims",
    "Action",
    "Fix",
    "Verification",
    "Caveats",
    "Participants",
    "WaitEdges",
    "SharedWaits",
    "ResponsibleParts",
    "SeenFrom",
    "SeenUntil",
    "Readings",
    "ConnectionAlias",
    "DatabaseName",
    "ObservedFrom",
    "ObservedUntil",
    "InputReadComplete",
    "ContextIssues",
];

/// The names that the last list of columns gives, whichever way the store writes them.
fn given_columns(definition: &str) -> Vec<&str> {
    let list = match definition.rsplit_once("| project ") {
        Some((_, list)) => list.split("\n| order by").next().unwrap(),
        None => definition.rsplit_once("SELECT C.").unwrap().1.split("\nFROM").next().unwrap(),
    };
    let (mut depth, mut start, mut columns) = (0, 0, Vec::new());
    for (at, letter) in list.char_indices() {
        match letter {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                columns.push(&list[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    columns.push(&list[start..]);
    columns.into_iter().map(|column| column_name(column.trim())).collect()
}

fn column_name(column: &str) -> &str {
    match column.rsplit_once(" AS ") {
        Some((_, name)) => name,
        None => column.split('=').next().unwrap(),
    }
}

#[test]
fn one_question_gives_incidents_and_findings_with_the_same_columns_and_the_worst_first() {
    let assets = configured(binding()).unwrap();
    let whole = definition(&assets.commands, "PilotAnswersAt");
    let given = given_columns(whole);
    assert_eq!(given[..ANSWER.len()], ANSWER);
    assert_eq!(given[ANSWER.len()..], ["ConfiguredRules", "AnalysisId", "RangeId"]);
    assert!(definition(&assets.commands, "PilotAnswers").contains("PilotAnswersAt("));

    let chosen = definition(&assets.commands, "PilotAnswerCases");
    // The findings once more, to leave out those that another analysis of their read overrules.
    for (table, reads) in [("CulpritIncidentsV1", 1), ("CulpritFindingsV1", 2)] {
        assert_eq!(chosen.matches(table).count(), reads, "{table}");
    }
    assert!(!whole.contains("NamespaceRows"), "only the rows of the chosen cases are read whole");
    for large in ["Participants", "Claims", "Sql", "RowContent"] {
        assert!(!chosen.contains(large), "{large} isn't needed to choose the cases");
    }
    assert!(chosen.replace(' ', "").contains(&format!("Rank<={MOST_ANSWERS}")));
    for order in [WORST_FIRST, NEWEST_FIRST] {
        assert_eq!(chosen.matches(order).count(), 1, "the store has the order of every other list: {order}");
    }
    let reads = definition(&assets.commands, "PilotAnswerReads");
    assert!(reads.contains(&OPEN_WITHOUT_NEWS_DAYS.to_string()));
}

#[test]
fn the_guide_prints_the_example_that_the_package_ships() {
    let assets = configured(binding()).unwrap();
    let example = assets.examples.iter().find(|example| example.name == "query-store-executions").unwrap();
    let guide = include_str!("../../../docs/warehouse-queries.md");
    assert!(guide.contains(&format!("```{}\n{}\n```", STORE.language, example.query)), "{}", example.query);
}

/// The archive grows with each day, and what the status, the fleet and the alarms say doesn't. A query that reads the rows
/// of every analysis for that was the slowest of the pack.
#[test]
fn what_runs_every_minute_reads_the_analyses_that_it_shows_and_not_the_whole_archive() {
    let assets = configured(binding()).unwrap();
    let every_analysis = ["PilotFindingRows(", "PilotChangeRows(", "PilotCountingFindings("];
    let calls = |name: &str| {
        let command = definition(&assets.commands, name);
        let is_called = |other: &&String| {
            let other = installed_name(other);
            other != name && command.contains(&format!("{other}("))
        };
        assets.commands.iter().filter(is_called).map(|other| installed_name(other).to_owned()).collect::<Vec<_>>()
    };
    for start in ["PilotStatusRows", "PilotNewIncidentWindow", "PilotHeldBackIncidents", "PilotNewDeadlocks"] {
        let (mut open, mut seen) = (vec![start.to_owned()], std::collections::BTreeSet::new());
        while let Some(name) = open.pop() {
            for whole in every_analysis {
                let command = definition(&assets.commands, &name);
                assert!(!command.contains(whole), "{start} reads every row of the archive in {name}: {whole}");
            }
            open.extend(calls(&name).into_iter().filter(|other| seen.insert(other.clone())));
        }
        assert!(seen.len() > 1, "{start}: {seen:?}");
    }
    let rows = assets.commands.iter().filter(|command| command.contains("CulpritIncidentsV1"));
    let whole = rows.filter(|command| command.contains("PilotAnalysisReads(")).map(|command| installed_name(command));
    let whole = whole.filter(|name| !name.starts_with("PilotAnswer")).collect::<Vec<_>>();
    assert!(whole.is_empty(), "the rows of every incident: {whole:?}");
}

/// Somebody closes a laptop, and nobody ever says that an incident ended. It stops counting after a week, but the status
/// says how many there are and since when the oldest has no news.
#[test]
fn an_incident_without_news_for_a_week_leaves_the_count_and_the_status_says_so() {
    let assets = configured(binding()).unwrap();
    let days = source_rhythm::UNREAD_AFTER_DAYS.to_string();
    let counting =
        assets.commands.iter().filter(|command| command.contains("AS IsFollowed") || command.contains("IsFollowed="));
    let counting = counting.collect::<Vec<_>>();
    assert!(matches!(counting[..], [one] if one.contains(&days)), "one place says who is still followed");
    // What is stored but not published, and what contradicts another copy, only says which incidents to look at.
    assert!(counting[0].contains("PilotNewestStates(") && counting[0].contains("PilotPossiblyOpen("));
    assert!(definition(&assets.commands, "PilotIncidentCounts").contains("WithoutNews"));
    for view in ["PilotStatusRows", "PilotFleetSummary"] {
        let shown = definition(&assets.commands, view);
        for column in ["ActiveIncidents", "UncertainIncidents", "IncidentsWithoutNews", "OldestNewsAt"] {
            assert!(shown.contains(column), "{view}: {column}");
        }
    }
    assert!(!definition(&assets.commands, "PilotFleetSummary").contains("PilotHeads("), "one place counts them");
}

/// A run can come late or fail, and the next one still has to see what arrived since the last that went well.
#[test]
fn what_an_alarm_looks_at_lasts_for_several_of_its_runs() {
    let assets = configured(binding()).unwrap();
    let (before, after) = STORE.seconds_ago;
    let pauses = alarms(&assets.operator).into_iter().map(|(group, rule)| {
        let minutes = group["interval"].as_str().unwrap().strip_suffix('m').unwrap().parse::<u64>().unwrap();
        let query = rule["data"][0]["model"][STORE.query].as_str().unwrap();
        let looks_back = query.split(before).skip(1).filter_map(|rest| rest.split_once(after)?.0.parse::<u64>().ok());
        let looks_back = looks_back.collect::<Vec<_>>();
        assert_eq!(looks_back, [rule["data"][0]["relativeTimeRange"]["from"].as_u64().unwrap()], "{query}");
        assert!(looks_back[0] >= 5 * minutes * 60, "every {minutes} minutes, {} seconds back", looks_back[0]);
        (rule["labels"]["culprit_notification"].as_str().unwrap(), minutes)
    });
    assert_eq!(pauses.collect::<Vec<_>>(), [("incident", 1), ("coverage", 5)]);
}
