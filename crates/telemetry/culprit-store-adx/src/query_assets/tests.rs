use super::configured;
use crate::{catalog::SchemaCatalog, eligibility};
use culprit_evidence::analytical::semantics::EligibilityScope;
use culprit_protocol::TelemetryStream;

#[path = "../../../../../tests/support/telemetry_store/query_assets.rs"]
mod shared;
use shared::binding;

const STORE: shared::Store = shared::Store {
    datasource: "grafana-azure-data-explorer-datasource",
    target: &[("queryType", "KQL"), ("resultFormat", "table")],
    query: "query",
    language: "kusto",
};

#[test]
fn the_script_stops_at_the_first_command_that_fails() {
    let assets = configured(binding()).unwrap();
    assert!(assets.script.starts_with(".execute database script with (ContinueOnErrors=false) <|\n"));
    assert!(assets.script.ends_with('\n'));
    assert_eq!(assets.examples.len(), 36);
    let text = assets.commands.join("\n");
    let basis = text.find("PilotHeadBasis").unwrap();
    let heads = text.find("PilotHeads").unwrap();
    assert!(text[basis..heads].contains("max(Revision)"));
    for panel in assets.operator.dashboard["panels"].as_array().unwrap() {
        assert_eq!(panel["targets"][0]["rawMode"], true);
    }
}

#[test]
fn namespace_membership_retains_the_published_resource_for_every_gold_family_while_scalar_scope_stays_local() {
    let assets = configured(binding()).unwrap();
    let catalog = SchemaCatalog::new().unwrap();
    for (stream, function) in [
        (TelemetryStream::DerivedIncidents, "PilotIncidentRows"),
        (TelemetryStream::DerivedFindings, "PilotFindingRows"),
        (TelemetryStream::DerivedChanges, "PilotChangeRows"),
        (TelemetryStream::DeadlockEvents, "CulpritDeadlocksV1NamespaceEligible"),
    ] {
        let schema = catalog.get(stream).unwrap();
        let namespace = assets
            .commands
            .iter()
            .find(|command| command.starts_with(&format!(".create-or-alter function {function}(")))
            .unwrap();
        assert!(namespace.contains("PublishedResource=ResourceId"));
        assert!(namespace.contains("or ResourceId != PublishedResource"));
        let scalar = eligibility::eligible(schema, EligibilityScope::Resource);
        assert!(scalar.contains("ResourceId == resource"));
        assert!(!scalar.contains("PublishedResource"));
        assert!(!scalar.contains('$'));
    }
}

#[test]
fn first_observation_consistency_precedes_its_window_and_is_shared_by_heads_alerts_and_status() {
    let assets = configured(binding()).unwrap();
    let definitions = &assets.commands;
    let original =
        definitions.iter().find(|command| command.contains("function PilotConsistentOriginalKeys(")).unwrap();
    for field in ["RevisionId", "OriginalRecordedAt", "Lifecycle", "OriginalReference"] {
        assert!(original.contains(field), "{field}");
    }
    assert!(!original.contains("rules-2") && !original.contains("window_from") && !original.contains("{from:"));
    let head = definitions
        .iter()
        .find(|command| command.contains("VIEW PilotHeadBasis ") || command.contains("function PilotHeadBasis("))
        .unwrap();
    assert!(head.contains("max(Revision)") && head.contains("PilotConsistentOriginalKeys(Rows)"));
    assert!(head.contains("PilotIncidentCompletenessFromRows(OriginalRows,asof)"));
    assert_eq!(head.matches("PilotIncidentRows(asof)").count(), 1);
    assert!(!head.contains("PilotCompleteness(asof)"));
    let alert = definitions
        .iter()
        .find(|command| {
            command.contains("VIEW PilotNewIncidentWindow ") || command.contains("function PilotNewIncidentWindow(")
        })
        .unwrap();
    assert!(alert.contains("PilotConsistentOriginals("));
    let status = definitions
        .iter()
        .find(|command| command.contains("VIEW PilotStatusRows ") || command.contains("function PilotStatusRows("))
        .unwrap();
    assert!(status.contains("PilotEpisodeCensus(Rows)"));
    let census = definitions.iter().find(|command| command.contains("function PilotEpisodeCensus(")).unwrap();
    assert!(census.contains("PilotOriginalRevisionCensus(Rows)"));
    assert!(original.contains("PilotOriginalRevisionCensus(Rows)"));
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
            .find(|command| command.starts_with(&format!(".create-or-alter function Pilot{wrapper}(")))
            .unwrap();
        assert!(command.contains("resource:string,window_from:datetime,window_until:datetime"));
        assert!(command.contains(&format!("Pilot{owner}(resource,window_from,window_until,now())")));
        assert_eq!(command.matches("now()").count(), 1);
        assert!(command.contains(&format!("PublicationTimeKnown={goes_by_arrival}")));
        for forbidden in [
            "CulpritIncidentsV1",
            "CulpritFindingsV1",
            "CulpritChangesV1",
            "summarize",
            "join",
            "ingestion_time",
            "ContractId",
            "EpisodeId",
            "Revision",
            "arg_max",
        ] {
            assert!(!command.contains(forbidden), "{wrapper}: {forbidden}");
        }
    }
    let status = assets
        .commands
        .iter()
        .find(|command| command.starts_with(".create-or-alter function PilotStatusNow("))
        .unwrap();
    assert!(
        status.contains("resource:string,max_age:timespan") && status.contains("PilotStatus(resource,now(),max_age)")
    );
    let status = assets
        .commands
        .iter()
        .find(|command| command.starts_with(".create-or-alter function PilotStatusRows("))
        .unwrap();
    assert!(status.contains("InterpretationRecordedAt=todatetime(Header.recorded_at)"));
    assert!(status.contains("JudgedReadUntil") && status.contains("stale"));
}

#[test]
fn normal_packs_bind_human_labels_and_windows_as_typed_values_and_keep_alert_state_outside_the_query() {
    let b = binding();
    let assets = configured(b.clone()).unwrap();
    for name in ["incident-window", "finding-window", "change-window", "recorded-incident-alert-window"] {
        let query = &assets.examples.iter().find(|example| example.name == name).unwrap().query;
        assert!(
            query
                .starts_with("declare query_parameters(resource:string,window_from:datetime,window_until:datetime);\n")
        );
        assert!(query.ends_with("(resource,window_from,window_until)"));
        assert!(!query.contains(&b.contract_id) && !query.contains(&b.recovery_store_id));
        assert!(!query.contains("ingestion_time") && !query.contains("Revision") && !query.contains("summarize"));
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
    assert!(query.contains("PilotStatusNow(resource,max_age)") && query.contains("LateSources"));
    assert!(query.contains("not(State in (\"observed\",\"partial\",\"no-longer-read\"))"));
}

#[test]
fn namespace_revision_extension_keeps_the_existing_scalar_renderer_byte_for_byte() {
    let catalog = SchemaCatalog::new().unwrap();
    let schema = catalog.get(culprit_protocol::TelemetryStream::DeadlockEvents).unwrap();
    let previous = r#".create function $TABLE$SCOPERows(contract:string,store:string,resource:string,captured_from:datetime,asof:datetime) {
let Rows=materialize($TABLE$SCOPEEligible(contract,store,resource,captured_from,asof) | where HasRecordId and ReferencesComplete);
let Epochs=Rows | summarize HeadEpoch=max(OwnerEpoch) by SourceId, RecordId;
let Owned=materialize(Rows | join kind=inner Epochs on SourceId, RecordId | where OwnerEpoch == HeadEpoch);
let Sequences=Owned | summarize HeadSequence=max(CaptureSequence) by SourceId, RecordId;
let Captured=materialize(Owned | join kind=inner Sequences on SourceId, RecordId | where CaptureSequence == HeadSequence);
let Versions=Captured | summarize HeadVersion=max(RepresentationVersion) by SourceId, RecordId;
Captured
| join kind=inner Versions on SourceId, RecordId
| where RepresentationVersion == HeadVersion
| project $COLUMNS
}
"#.replace("$SCOPE", "").replace("$TABLE", schema.table()).replace("$COLUMNS", &schema.columns().iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(", "));
    assert_eq!(eligibility::rows(schema, EligibilityScope::Resource, true), previous);
    let namespace = eligibility::rows(schema, EligibilityScope::Namespace, true);
    assert!(!namespace.contains("resource:string") && !namespace.contains("resource,") && !namespace.contains('$'));
    assert!(namespace.contains("CulpritDeadlocksV1NamespaceEligible(contract,store,captured_from,asof)"));
}

#[cfg(feature = "write")]
#[test]
fn optional_queued_batching_is_adx_owned_and_never_part_of_helper_or_dashboard_installation() {
    let assets = configured(binding()).unwrap();
    assert!(!assets.script.contains("ingestionbatching"));
    assert!(!serde_json::to_string(&assets.operator.dashboard).unwrap().contains("ingestionbatching"));
    let example = &assets.examples.iter().find(|example| example.name == "opt-in-adx-queued-batching").unwrap().query;
    let (tables, _) = example.strip_prefix(".alter-merge tables (").unwrap().split_once(')').unwrap();
    let created = crate::deployment::DeploymentAssets::new().unwrap().routes;
    assert_eq!(tables.split(',').collect::<Vec<_>>(), created.iter().map(|route| &route.table).collect::<Vec<_>>());
    assert!(example.contains("MaximumBatchingTimeSpan") && example.contains("00:00:30"));
    assert!(!example.contains("streaming") && !example.contains("MaximumRawDataSizeMB"));
}

#[test]
fn each_revision_shows_the_analysis_by_the_configured_rules_or_else_the_newest_and_one_function_says_so() {
    let assets = configured(binding()).unwrap();
    let definition = |name: &str| {
        let start = format!(".create-or-alter function Pilot{name}(");
        assets.commands.iter().find(|command| command.starts_with(&start)).unwrap()
    };
    let shown = definition("ShownAnalyses");
    assert!(shown.contains("ConfiguredRules desc,RecordedAt desc,AnalysisId desc"));
    assert!(shown.contains("coalesce(PilotConfiguredInterpretation(Analyzer,RulesVersion),false)"));
    let users = assets.commands.iter().filter(|command| command.contains("PilotShownAnalyses(Rows)"));
    let users = users.map(|command| defined_by(command)).collect::<Vec<_>>();
    assert_eq!(users, ["PilotEpisodeCensus", "PilotHeadBasis", "PilotHistoryWindow"]);
    let cases = definition("AnswerCases");
    let analysis =
        cases.find("| order by CaseId asc,Revision asc,ConfiguredRules desc,RecordedAt desc,AnalysisId desc,");
    assert!(analysis.unwrap() < cases.find("Seen=Found").unwrap(), "one analysis of a revision is one reading");
    assert!(cases.contains("coalesce(PilotConfiguredInterpretation(Analyzer,RulesVersion),false)"));
    assert!(
        cases.contains("| where PilotConfiguredInterpretation(Analyzer,RulesVersion)"),
        "a finding has no revision"
    );
    assert!(!definition("AnswerReads").contains("rules_version"), "an older analysis can be the only one");
    let heads = definition("Heads");
    assert_eq!(heads.matches("PilotHeadBasis(asof)").count(), 1);
    assert!(heads.contains("isnotnull(RecordedAt)"));
    let census = heads.find("CulpritSigConflict=").unwrap();
    let accepted = heads.find("| where CulpritEpOrd == 1 and CulpritConflicts == 0").unwrap();
    assert!(census < accepted, "copies of one analysis that contradict each other show nothing");
    assert!(heads.contains("PilotInterpretationSignature(AnalysisId,DetailSha256,"));
    assert!(heads.contains("| project-away InterpretationSignature,"));
    assert!(!heads.contains("take_any(*)") && !heads.contains("arg_max("));
    for window in ["IncidentWindow", "HistoryWindow", "NewIncidentWindow"] {
        assert!(definition(window).contains(",ConfiguredRules,OtherAnalyses,OtherRulesVersions\n"), "{window}");
    }
    for command in &assets.commands {
        let owners = ["PilotEpisodeCensus(", "PilotQueryStoreSelection("];
        if !owners.iter().any(|owner| command.starts_with(&format!(".create-or-alter function {owner}"))) {
            assert!(
                !command.contains("arg_max("),
                "native revision, publication and time guards retain their original owner"
            );
        }
    }
}

#[test]
fn head_basis_applies_one_whole_resource_veto_after_original_consistency_and_raw_revision_selection() {
    let assets = configured(binding()).unwrap();
    let basis = assets
        .commands
        .iter()
        .find(|command| command.starts_with(".create-or-alter function PilotHeadBasis("))
        .unwrap();
    let maximum = basis.find("Revision=max(Revision) by ResourceId,").unwrap();
    let consistency = basis.find("PilotConsistentOriginalKeys(Rows)").unwrap();
    let raw_head = basis.find("| join kind=leftsemi Versions on ResourceId,").unwrap();
    let complete = basis.find("| join kind=leftsemi CompleteResources on ResourceId").unwrap();
    assert!(maximum < raw_head && consistency < raw_head && raw_head < complete);
    assert_eq!(basis.matches("CompleteResources on ResourceId").count(), 1);
    assert!(basis.contains("let Rows=OriginalRows;"));
    assert!(basis.trim_end().ends_with("| join kind=leftsemi CompleteResources on ResourceId\n}"));
    let shown = basis.find("(PilotShownAnalyses(Rows)) on ResourceId,").unwrap();
    assert!(raw_head < shown && shown < complete, "the newest revision is chosen before its analysis");
    assert!(!basis.contains("RulesVersion") && !basis.contains("Analyzer"));
}

#[test]
fn status_uses_one_compact_episode_census_and_names_each_database_once() {
    let assets = configured(binding()).unwrap();
    let status = assets
        .commands
        .iter()
        .find(|command| command.starts_with(".create-or-alter function PilotStatusRows("))
        .unwrap();
    assert_eq!(status.matches("PilotEpisodeCensus(Rows)").count(), 1);
    assert_eq!(status.matches("PilotIncidentRows(asof)").count(), 1);
    assert_eq!(status.matches("PilotIncidentCompletenessFromRows(Rows,asof)").count(), 1);
    assert!(
        !status.contains("PilotHeads(")
            && !status.contains("PilotConsistentOriginals(")
            && !status.contains("FirstCounts")
    );
    assert!(status.contains("SelectedInterpretation and coalesce(Missing == 0,false)"));
    assert!(status.contains("OriginalHeadCount=count(),SelectedHeadCount=countif(SelectedHead),UnavailableFirstCount=countif(SelectedHead and not(HasFirstOriginal)) by ResourceId"));
    assert!(status.contains("let Headers=materialize(PilotCompleteness(asof));"));
    let newest = "order by ResourceId asc,CollectedUntil desc,JudgedReadUntil desc,RangeId desc\n    | where ResourceId != prev(ResourceId)";
    assert!(status.contains(newest), "two analyses that end at the same moment are still one database");
    assert!(!status.contains("arg_max"));
}

#[test]
fn bounded_signature_sets_keep_unknown_classes_and_raw_revision_selection_in_the_shared_census() {
    let assets = configured(binding()).unwrap();
    let definition = |name: &str| {
        assets
            .commands
            .iter()
            .find(|command| command.starts_with(&format!(".create-or-alter function Pilot{name}(")))
            .unwrap()
    };
    let signature = definition("OriginalSignature");
    assert!(signature.contains("tostring(pack_array(RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference))"));
    let original = definition("OriginalRevisionCensus");
    assert!(original.contains("make_set(OriginalSignature,2)"));
    assert!(original.contains("UnknownSignatures=countif(isempty(OriginalSignature))"));
    assert!(original.contains(
        "OriginalValid=array_length(OriginalSignatures) == 1 and UnknownOriginals == 0 and UnknownSignatures == 0"
    ));
    let census = definition("EpisodeCensus");
    assert!(
        !census.contains("| where"),
        "unknown or unconfigured newer raw revisions cannot be filtered before head selection"
    );
    assert!(
        census.contains(
            "make_set(InterpretationSignature,2),UnknownSignatures=countif(isempty(InterpretationSignature))"
        )
    );
    assert!(census.contains("InterpretationValid=array_length(Signatures) == 1 and UnknownSignatures == 0"));
    assert!(census.contains("join kind=leftouter Interpretations on ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision"));
    assert!(census.contains("OriginalValid and isnotnull(Revision) and coalesce(InterpretationValid,false)"));
    assert!(census.contains("FirstOriginalCount=countif(Revision == todecimal(1) and OriginalValid),arg_max(Revision,SelectedInterpretation)"));
    assert!(census.contains("PilotInterpretationSignature(AnalysisId,DetailSha256,"));
    let consistent = definition("ConsistentOriginals");
    assert_eq!(consistent.matches("PilotIncidentRows(asof)").count(), 1);
    assert!(consistent.contains("PilotOriginalRevisionCensus(PilotIncidentRows(asof))"));
    assert!(!consistent.contains("join"));
}

#[test]
fn publication_and_eligibility_are_single_pass_without_self_joins_and_alerts_materialize_before_projection() {
    let assets = configured(binding()).unwrap();
    let published = assets
        .commands
        .iter()
        .find(|command| command.starts_with(".create-or-alter function CulpritPublishedNamespaceV1("))
        .unwrap();
    assert!(!published.contains("materialize(") && !published.contains("join"));
    assert!(
        published.contains("summarize Variants=count(),take_any(*) by RangeId")
            && published.contains("| where Variants == 1")
    );
    for function in ["PilotIncidentRows", "PilotFindingRows", "PilotChangeRows"] {
        let eligible = assets
            .commands
            .iter()
            .find(|command| command.starts_with(&format!(".create-or-alter function {function}(")))
            .unwrap();
        assert!(!eligible.contains("materialize(") && !eligible.contains("take_any(*)"));
        assert!(!eligible.contains("join kind=leftsemi") && !eligible.contains("join kind=leftanti"));
        assert!(eligible.contains("PresentRows == ExpectedRows") && eligible.contains("Variants != 1"));
    }
    let alert_wrapper = assets
        .commands
        .iter()
        .find(|command| command.starts_with(".create-or-alter function PilotRecordedIncidentAlertsDuring("))
        .unwrap();
    assert!(
        alert_wrapper.contains("let Selected=materialize(PilotNewIncidents(resource,window_from,window_until,now()));")
    );
}

fn defined_by(command: &str) -> &str {
    command.split_once(" function ").unwrap().1.split_once('(').unwrap().0
}

#[test]
fn every_function_is_installed_after_the_ones_that_it_calls() {
    let assets = configured(binding()).unwrap();
    let installed = assets.commands.iter().map(|command| defined_by(command)).collect::<Vec<_>>();
    for (at, command) in assets.commands.iter().enumerate() {
        for later in &installed[at + 1..] {
            assert!(!command.contains(&format!("{later}(")), "{} calls {later}", installed[at]);
        }
    }
}

#[test]
fn a_standalone_query_store_view_has_the_installed_bodies_and_needs_only_the_tables() {
    let assets = configured(binding()).unwrap();
    let base = eligibility::published(&SchemaCatalog::new().unwrap(), EligibilityScope::Resource);
    let bodies = assets.commands.iter().chain([&base]).map(|command| {
        let body = command.trim_end().strip_suffix('}').unwrap().split_once('{').unwrap().1;
        (defined_by(command), body.trim())
    });
    let bodies = bodies.collect::<std::collections::BTreeMap<_, _>>();
    let standalone = |name: &str| name.starts_with("query-store-") && name.ends_with("-standalone");
    let standalone = assets.examples.iter().filter(|example| standalone(example.name)).collect::<Vec<_>>();
    assert_eq!(standalone.len(), 3);
    for example in standalone {
        let query = &example.query;
        let (parameters, rest) = query.split_once(";\n").unwrap();
        assert_eq!(parameters, "declare query_parameters(resource:string,window_from:datetime,window_until:datetime)");
        assert!(!query.contains(".create") && !query.contains('$'), "{}", example.name);
        assert!(!query.contains("\n\n"), "a blank line ends a query in the web editor: {}", example.name);
        assert!(query.len() < 64 * 1024, "{}: {}", example.name, query.len());
        let mut declared = Vec::new();
        for part in rest.split("\n};\n") {
            for (name, body) in &bodies {
                let own = part.starts_with(&format!("let {name}=("));
                if own {
                    assert!(part.ends_with(*body), "{name}");
                    declared.push(*name);
                } else if part.contains(&format!("{name}(")) {
                    assert!(declared.contains(name), "{}: {name} is used before it exists", example.name);
                }
            }
        }
        assert!(rest.ends_with("(resource,window_from,window_until)"));
    }
}

const FRESHNESS: [&str; 4] = [
    "activity-freshness-standalone",
    "incident-freshness-standalone",
    "poll-gaps-standalone",
    "long-poll-gaps-standalone",
];

/// The words of a query, without its comments and texts.
fn words(query: &str) -> Vec<String> {
    let code = query.lines().filter(|line| !line.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    let code = code.split('"').step_by(2).collect::<Vec<_>>().join(" ");
    let word = |text: char| !(text.is_ascii_alphanumeric() || text == '_');
    code.split(word).filter(|word| !word.is_empty()).map(Into::into).collect()
}

#[test]
fn the_freshness_queries_only_read_and_need_nothing_installed() {
    let b = binding();
    let assets = configured(b.clone()).unwrap();
    for name in FRESHNESS {
        let query = &assets.examples.iter().find(|example| example.name == name).unwrap().query;
        assert!(query.contains("declare query_parameters(window_from:datetime,window_until:datetime);"), "{name}");
        assert!(query.contains(&b.contract_id) && query.contains(&b.recovery_store_id), "{name}");
        assert!(!query.lines().any(|line| line.trim_start().starts_with('.')), "{name} has a command");
        assert!(!query.contains(&b.policy.name), "{name} calls an installed helper");
        assert!(!query.contains("\n\n") && !query.contains('$') && query.len() < 64 * 1024, "{name}");
        assert!(!assets.script.contains(query.as_str()));
    }
}

/// A query fails or counts nothing when it names a column that a table doesn't have.
#[test]
fn the_freshness_queries_name_only_columns_that_the_tables_have() {
    let catalog = SchemaCatalog::new().unwrap();
    let tables = catalog.tables().map(|schema| schema.table());
    let columns = catalog.tables().flat_map(|schema| schema.columns().iter().map(|column| column.name.as_str()));
    let known = tables.chain(columns).collect::<std::collections::BTreeSet<_>>();
    let assets = configured(binding()).unwrap();
    for name in FRESHNESS {
        let query = &assets.examples.iter().find(|example| example.name == name).unwrap().query;
        // Everything else in capitals gets its value in the query itself.
        let gets_value = |word: &str| {
            let starts = |rest: &str| rest.starts_with('=') && !rest.starts_with("==");
            query.match_indices(word).any(|(at, _)| {
                !query[..at].ends_with(|before: char| before.is_ascii_alphanumeric())
                    && starts(query[at + word.len()..].trim_start())
            })
        };
        let unknown = words(query)
            .into_iter()
            .filter(|word| word.starts_with(|first: char| first.is_ascii_uppercase()) && word != "P")
            .filter(|word| !known.contains(word.as_str()) && !gets_value(word))
            .collect::<std::collections::BTreeSet<_>>();
        assert!(unknown.is_empty(), "{name}: {unknown:?}");
    }
}

/// A collector that lost its journal reads the last hour again.
#[test]
fn a_deadlock_that_was_captured_twice_is_one_row() {
    let assets = configured(binding()).unwrap();
    let rows =
        assets.commands.iter().find(|command| command.contains("function CulpritDeadlocksV1NamespaceRows(")).unwrap();
    assert!(rows.contains("HeadSequence=max(CaptureSequence) by SourceId, RecordId"), "{rows}");
}
