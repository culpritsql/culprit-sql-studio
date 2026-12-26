use super::configured;
use culprit_evidence::analytical::ranked_answers::SHOWN_FIRST;

#[path = "../../../../../tests/support/telemetry_store/query_assets.rs"]
mod shared;
use shared::binding;

const STORE: shared::Store = shared::Store {
    datasource: "grafana-clickhouse-datasource",
    target: &[("editorType", "sql"), ("queryType", "table")],
    query: "rawSql",
    language: "sql",
};

#[test]
fn the_script_replaces_views_that_run_with_the_rights_of_the_caller() {
    let assets = configured(binding()).unwrap();
    let text = assets.commands.join("\n");
    assert!(text.contains("SQL SECURITY INVOKER") && !text.contains("arg_max("));
    assert!(assets.script.starts_with("CREATE OR REPLACE VIEW ") && assets.script.ends_with(";\n"));
    assert_eq!(assets.examples.len(), 28);
    let originals = text.find("PilotConsistentOriginals").unwrap();
    let basis = text.find("PilotHeadBasis").unwrap();
    let heads = text.find("PilotHeads").unwrap();
    assert!(text[originals..basis].contains("max(Revision)"));
    assert!(text[basis..heads].contains("Revision=HeadRevision"));
}

#[test]
fn resources_read_the_single_shared_completeness_owner_after_its_dependencies_are_defined() {
    let assets = configured(binding()).unwrap();
    let definitions = &assets.commands;
    let position = |name: &str| {
        definitions
            .iter()
            .position(|command| {
                command.starts_with(&format!("CREATE OR REPLACE VIEW Pilot{name} SQL SECURITY INVOKER AS"))
            })
            .unwrap()
    };
    let completeness = position("Completeness");
    let resources = position("Resources");
    assert!(completeness < resources);
    let query = &definitions[resources];
    assert!(query.contains("OutputRowsComplete"));
    assert!(query.contains("FROM PilotCompleteness(asof="));
    assert!(!query.contains("FROM PilotHeaders("));
    assert!(!query.contains("count()"));
    for name in ["IncidentRows", "FindingRows", "ChangeRows"] {
        assert!(position(name) < completeness);
    }
}

/// ClickHouse plans a view again for each of its uses, with everything below it.
#[test]
fn the_status_asks_for_its_rows_once_and_a_head_checks_only_its_incidents() {
    let assets = configured(binding()).unwrap();
    let uses = |view: &str, used: &str| {
        let start = format!("CREATE OR REPLACE VIEW Pilot{view} SQL SECURITY INVOKER AS");
        let command = assets.commands.iter().find(|command| command.starts_with(&start)).unwrap();
        command.matches(&format!(" Pilot{used}(asof=")).count()
    };
    assert_eq!((uses("Status", "StatusRows"), uses("StatusRows", "Completeness")), (1, 1));
    assert_eq!((uses("HeadBasis", "IncidentCompleteness"), uses("HeadBasis", "Completeness")), (1, 0));
    let read = ["Headers", "IncidentBatches", "FindingBatches", "ChangeBatches"];
    assert_eq!(read.map(|rows| uses("IncidentCompleteness", rows)), [1, 1, 0, 0]);
    assert_eq!(read.map(|rows| uses("Completeness", rows)), [1; 4]);
    assert_eq!((uses("CountingFindings", "FindingRows"), uses("NewFindings", "CountingFindings")), (1, 1));
    // The same is true of a named subquery. What it found is asked once for the rows and once for all their cases.
    let new = assets.commands.iter().find(|command| command.contains("VIEW PilotNewFindings ")).unwrap();
    assert_eq!(new.matches("FROM Found").count(), 2);
}

#[test]
fn first_observation_consistency_precedes_its_window_and_is_shared_by_heads_alerts_and_status() {
    let assets = configured(binding()).unwrap();
    let definitions = &assets.commands;
    let original = definitions
        .iter()
        .find(|command| {
            command.contains("VIEW PilotConsistentOriginals ") || command.contains("function PilotConsistentOriginals(")
        })
        .unwrap();
    for field in ["RevisionId", "OriginalRecordedAt", "Lifecycle", "OriginalReference"] {
        assert!(original.contains(field), "{field}");
    }
    assert!(!original.contains("rules-2") && !original.contains("window_from") && !original.contains("{from:"));
    let head = definitions
        .iter()
        .find(|command| command.contains("VIEW PilotHeadBasis ") || command.contains("function PilotHeadBasis("))
        .unwrap();
    assert!(original.contains("max(Revision)"));
    assert!(head.contains("Revision=HeadRevision") && head.contains("PilotConsistentOriginals("));
    let alert = definitions
        .iter()
        .find(|command| {
            command.contains("VIEW PilotNewIncidentWindow ") || command.contains("function PilotNewIncidentWindow(")
        })
        .unwrap();
    assert!(alert.contains("PilotConsistentOriginals(") && alert.contains("FirstRecordedObservation"));
    let status = definitions
        .iter()
        .find(|command| command.contains("VIEW PilotStatusRows ") || command.contains("function PilotStatusRows("))
        .unwrap();
    assert!(status.contains("PilotHeads(") && status.contains("FirstRecordedObservation"));
    assert!(status.contains("first-observation-unavailable") && status.contains("UnavailableFirstObservations"));
}

#[test]
fn normal_resource_windows_delegate_to_the_existing_published_gold_owners_without_plumbing_or_new_rules() {
    let assets = configured(binding()).unwrap();
    for (wrapper, owner, goes_by_arrival) in [
        ("IncidentsDuring", "Incidents", false),
        ("FindingsDuring", "Findings", false),
        ("ChangesDuring", "Changes", false),
        ("RecordedIncidentAlertsDuring", "NewIncidents", true),
    ] {
        let command = assets
            .commands
            .iter()
            .find(|command| {
                command.starts_with(&format!("CREATE OR REPLACE VIEW Pilot{wrapper} SQL SECURITY INVOKER AS"))
            })
            .unwrap();
        assert!(command.contains(&format!("FROM Pilot{owner}(resource={{resource:String}},from={{window_from:DateTime64(9, 'UTC')}},until={{window_until:DateTime64(9, 'UTC')}},asof=now64(9,'UTC'))")));
        assert_eq!(command.matches("now64(").count(), 1);
        assert!(command.contains(&format!("toBool({}) AS PublicationTimeKnown", u8::from(goes_by_arrival))));
        for forbidden in [
            "CulpritIncidentsV1",
            "CulpritFindingsV1",
            "CulpritChangesV1",
            "GROUP BY",
            "JOIN",
            "ingestion_time",
            "ContractId",
            "EpisodeId",
            "Revision",
            "argMax",
        ] {
            assert!(!command.contains(forbidden), "{wrapper}: {forbidden}");
        }
    }
    let status = assets
        .commands
        .iter()
        .find(|command| command.starts_with("CREATE OR REPLACE VIEW PilotStatusNow SQL SECURITY INVOKER AS"))
        .unwrap();
    assert!(status.contains(
        "PilotStatus(resource={resource:String},asof=now64(9,'UTC'),max_age_seconds={max_age_seconds:UInt32})"
    ));
    let status = assets
        .commands
        .iter()
        .find(|command| command.starts_with("CREATE OR REPLACE VIEW PilotStatusRows SQL SECURITY INVOKER AS"))
        .unwrap();
    assert!(status.contains("JSONExtractString(Header,'recorded_at'),9,'UTC') AS InterpretationRecordedAt"));
    assert!(status.contains("H.JudgedReadUntil"));
    let fallback = assets
        .commands
        .iter()
        .find(|command| command.starts_with("CREATE OR REPLACE VIEW PilotStatus SQL SECURITY INVOKER AS"))
        .unwrap();
    assert!(fallback.contains("NULL AS InterpretationRecordedAt"));
}

#[test]
fn normal_packs_bind_human_labels_and_windows_as_typed_values_and_keep_alert_state_outside_the_query() {
    let b = binding();
    let assets = configured(b.clone()).unwrap();
    for name in ["incident-window", "finding-window", "change-window", "recorded-incident-alert-window"] {
        let query = &assets.examples.iter().find(|example| example.name == name).unwrap().query;
        assert!(query.contains("resource={resource:String},window_from={window_from:DateTime64(9, 'UTC')},window_until={window_until:DateTime64(9, 'UTC')}"));
        assert!(!query.contains(&b.contract_id) && !query.contains(&b.recovery_store_id));
        assert!(!query.contains("ingestion_time") && !query.contains("Revision") && !query.contains("GROUP BY"));
    }
    let alert = assets
        .commands
        .iter()
        .find(|command| {
            command.contains("function PilotNewIncidentWindow(") || command.contains("VIEW PilotNewIncidentWindow ")
        })
        .unwrap();
    for field in [
        "Lifecycle",
        "EnrichmentStatus",
        "OriginalIntervalFrom",
        "OriginalIntervalUntil",
        "FirstRecordedObservation",
        "SeenFrom",
        "InterpretationRecordedAt",
    ] {
        assert!(alert.contains(field), "{field}");
    }
    let query = &assets.examples.iter().find(|example| example.name == "evidence-availability-alert").unwrap().query;
    assert!(
        query.contains("PilotStatusNow(resource={resource:String},max_age_seconds={max_age_seconds:UInt32})")
            && query.contains("LateSources")
    );
    assert!(query.contains(&super::operators::missing_data()));
}

#[test]
fn each_revision_shows_the_analysis_by_the_configured_rules_or_else_the_newest_and_one_view_says_so() {
    let assets = configured(binding()).unwrap();
    let definition = |name: &str| {
        let start = format!("CREATE OR REPLACE VIEW Pilot{name} ");
        assets.commands.iter().find(|command| command.starts_with(&start)).unwrap()
    };
    let analyses = definition("Analyses");
    let order = "ORDER BY isNull(RecordedAt),ConfiguredRules desc,RecordedAt desc,AnalysisId desc";
    assert_eq!(analyses.matches(order).count(), 2);
    let cases = definition("AnswerCases");
    let order = format!("(PARTITION BY Kind,CaseId,Revision ORDER BY {SHOWN_FIRST},");
    assert!(
        cases.find(&order).unwrap() < cases.find("AS Readings").unwrap(),
        "one analysis of a revision is one reading"
    );
    assert!(!definition("AnswerReads").contains("rules_version"), "an older analysis can be the only one");
    for view in ["HeadBasis", "HistoryWindow"] {
        assert!(definition(view).contains("AnalysisRank=1 AND isNotNull(RecordedAt)"), "{view}");
    }
    let readers = assets.commands.iter().filter(|command| command.contains("FROM PilotAnalyses("));
    assert_eq!(readers.count(), 2, "the originals and the history");
    assert!(definition("Heads").contains("BodyVersions=1"), "copies of one analysis that contradict each other");
    for window in ["IncidentWindow", "HistoryWindow", "NewIncidentWindow"] {
        assert!(definition(window).contains("OtherRulesVersions"), "{window}");
    }
}

#[test]
fn every_view_is_installed_after_the_ones_that_it_reads() {
    let assets = configured(binding()).unwrap();
    let name = |command: &str| {
        command.strip_prefix("CREATE OR REPLACE VIEW ").unwrap().split_once(' ').unwrap().0.trim_matches('`').to_owned()
    };
    let installed = assets.commands.iter().map(|command| name(command)).collect::<Vec<_>>();
    for (at, command) in assets.commands.iter().enumerate() {
        for later in &installed[at + 1..] {
            assert!(!command.contains(&format!("{later}(")), "{} reads {later}", installed[at]);
        }
    }
}

/// A collector that lost its journal reads the last hour again.
#[test]
fn a_deadlock_that_was_captured_twice_is_one_row() {
    let assets = configured(binding()).unwrap();
    let rows =
        assets.commands.iter().find(|command| command.contains("VIEW CulpritDeadlocksV1NamespaceRows ")).unwrap();
    assert!(rows.contains("max(CaptureSequence) OVER (PARTITION BY SourceId,RecordId) AS HeadSequence"), "{rows}");
}
