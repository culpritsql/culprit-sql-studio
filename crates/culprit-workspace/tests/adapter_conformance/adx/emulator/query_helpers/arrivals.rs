//! The KQL half of the shared cases about what arrived, and of those about late sources. The copies have a recovery store
//! of their own, so nothing else in the emulator's tables belongs to them.
use super::*;
use crate::adapter_conformance::{
    arrivals::{
        Alert, DeadlockRow, OVER, Row, Rules, STEPS, alarms, arriving, assert_both_times, assert_goes_on,
        assert_heads_at, assert_new_deadlocks, assert_told, databases, deadlocks_arriving, held_back,
    },
    open_incidents::{self, Counts, IncidentView},
    several_analyses,
    source_rhythm::{
        COMPLETE, CUT_SHORT, NO_COUNTS, assert_alarms, assert_states, assert_statuses, published, written_counts,
    },
};
use culprit_evidence::analytical::query_helpers::{
    QueryHelperAssets,
    operators::{HELD_BACK_INCIDENT, NAMED_INCIDENT, OTHER_INCIDENTS},
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

const TABLES: [&str; 3] = ["CulpritPublishedRangesV1", "CulpritIncidentsV1", "CulpritFindingsV1"];

fn text(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

/// The views of the cases, which begin with one published analysis of the range `template`.
pub(super) struct Copies<'a> {
    emulator: &'a Emulator,
    template: String,
    name: &'static str,
    store: String,
    assets: QueryHelperAssets,
}
impl<'a> Copies<'a> {
    pub(super) fn new(
        emulator: &'a Emulator,
        name: &'static str,
        template: &CommittedRange,
        description: &DerivedDiagnosisDescription,
    ) -> Self {
        let mut own = binding(template, description.analyzer.clone(), description.rules_version.clone());
        own.policy.name = name.into();
        own.recovery_store_id = culprit_model::plan::digest(name.as_bytes()).to_string();
        let store = own.recovery_store_id.clone();
        let assets = culprit_store_adx::query_assets::configured(own).unwrap();
        for command in &assets.commands {
            emulator.management(true, &unchecked(command));
        }
        emulator.finished(&format!("the functions of the views again, for {name}"));
        Self { emulator, template: template.manifest().range_id.clone(), name, store, assets }
    }

    /// Appends a copy of the template's row in `table` for each of `rows`, with other values in some columns.
    pub(super) fn append(&self, table: &str, names: &str, rows: &str, replaced: &str) {
        self.append_from(&self.template, table, names, rows, replaced);
    }

    fn append_from(&self, template: &str, table: &str, names: &str, rows: &str, replaced: &str) {
        // Kusto appends by the order of the columns, and `extend` moves a column that it replaces to the end.
        let catalog = SchemaCatalog::new().unwrap();
        let schema = catalog.tables().find(|schema| schema.table() == table).unwrap();
        let columns = schema.columns().iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(",");
        self.emulator.management(
            true,
            &format!(
                ".append {table} <|\nlet Rows=datatable({names})[{rows}];\n{table} | where RangeId == {} | take 1 | extend CulpritJoin=1\n| join kind=inner (Rows | extend CulpritJoin=1) on CulpritJoin\n| extend RecoveryStoreId={},{replaced}\n| project {columns}",
                text(template),
                text(&self.store)
            ),
        );
    }

    pub(super) async fn strings(&self, query: String, names: &[&str]) -> Vec<Vec<String>> {
        let columns = names.iter().map(|name| Column { column_name: (*name).into(), column_type: "string".into() });
        let rows = self.emulator.values(query, BTreeMap::new(), columns.collect()).await;
        let texts = |row: Vec<Value>| row.iter().map(|cell| cell.as_str().unwrap().to_owned()).collect();
        rows.into_iter().map(texts).collect()
    }

    fn alarm(&self, number: usize) -> &str {
        let rule = &self.assets.operator.alerts["groups"][number]["rules"][0];
        rule["data"][0]["model"]["query"].as_str().unwrap()
    }

    async fn now(&self) -> String {
        self.strings("print Now=tostring(now())".into(), &["Now"]).await.remove(0).remove(0)
    }

    /// Lets the copies arrive now. `began` is the time at which the cases begin.
    fn deliver(&self, began: &str, rows: &[Row]) {
        let names = "NRange:string,NResource:string,NAlias:string,NSource:string,NEnded:long,NCase:string,NRevision:long,NLifecycle:string,NScore:real,NRules:string,NTables:string,NSeverity:string,NWhole:bool,NPlace:long,NCases:long,NAnalysis:string,NRecorded:long,NCheck:string,NJudged:string,NFirst:long,NLast:long,NGoesOn:string";
        let written = |row: &Row| {
            let (rules, tables) = match row.rules {
                Rules::Current => ("", ""),
                Rules::Others => ("rules of another version", ""),
                Rules::ForeignArchive => ("rules of another version", "0000"),
            };
            format!(
                "\"{}\",\"{}\",\"{}\",\"{}\",{},\"{}\",{},\"{}\",{}.0,\"{rules}\",\"{tables}\",\"{}\",{},{},{},\"{}\",{},\"{}\",{},{},{},\"{}\"",
                row.range_id,
                row.resource_id,
                row.alias,
                row.judged_source_id,
                row.read_ended,
                row.case_id,
                row.revision,
                row.lifecycle,
                row.score,
                row.severity,
                row.is_whole,
                row.place,
                row.cases,
                row.analysis_id,
                row.recorded,
                row.check,
                text(&json!(row.conclusive_checks).to_string()),
                row.seen[0],
                row.seen[1],
                row.goes_on_in
            )
        };
        let ended = format!("datetime({began})-NEnded*1m");
        let shared = format!(
            "RangeId=NRange,AnalysisId=NAnalysis,RecordedAt=datetime({began})-NRecorded*1m,RulesVersion=iff(isempty(NRules),RulesVersion,NRules),ResourceId=NResource,ConnectionAlias=NAlias,JudgedReadUntil={ended},CollectedFrom={ended},CollectedUntil={ended},SchemaDigest=iff(isempty(NTables),SchemaDigest,NTables),ContractId=iff(isempty(NTables),ContractId,NTables)"
        );
        let analysis = format!(
            "CaseId=NCase,Score=NScore,OriginalObservedUntil={ended},InputReadComplete=NWhole,RowOrdinal=NPlace"
        );
        let at = |time: &str| format!("tostring({time})");
        let own = [
            r#"PublicationId=NRange,HasJudgedSourceId=true,JudgedSourceId=NSource,ConclusiveChecks=NJudged,Batches=replace_string(Batches,'"rows":1,',strcat('"rows":',tostring(NCases),','))"#.to_owned(),
            format!(
                "{analysis},OriginalObservedFrom={ended},EpisodeId=NCase,Revision=todecimal(NRevision),RevisionId=strcat(NCase,tostring(NRevision)),Lifecycle=NLifecycle,GoesOnIn=NGoesOn,HasGoesOnIn=isnotempty(NGoesOn),OriginalRecordedAt={ended},NativeFirstSeenAt={},NativeLastSeenAt={}",
                at(&format!("datetime({began})-NFirst*1m")),
                at(&format!("datetime({began})-NLast*1m"))
            ),
            format!(
                "{analysis},OriginalObservedFrom={ended}-1h,FindingId=strcat(NRange,NCase),CheckId=NCheck,Severity=NSeverity,Actionability=\"needs-attention\",Inactive=false"
            ),
        ];
        // The publication arrives last, as it does when the collector delivers.
        let holds: [fn(&Row) -> bool; 3] = [|row| row.place == 1, |row| row.has_incident, |row| row.has_finding];
        for ((table, own), holds) in TABLES.iter().zip(own).zip(holds).rev() {
            let rows = rows.iter().filter(|row| holds(row)).map(written).collect::<Vec<_>>().join(",\n");
            if rows.is_empty() {
                continue;
            }
            self.append(table, names, &rows, &format!("{shared},{own}"));
        }
    }

    /// Lets the copies of the published deadlock `template` arrive now.
    fn deliver_deadlocks(&self, template: &str, began: &str, rows: &[DeadlockRow]) {
        let names = "NRange:string,NResource:string,NSource:string,NPosition:string,NHappened:long,NTexts:bool";
        let rows = rows.iter().map(|row| {
            format!(
                "\"{}\",\"{}\",\"{}\",\"{}\",{},{}",
                row.range_id, row.resource_id, row.source_id, row.position, row.happened, row.has_texts
            )
        });
        let rows = rows.collect::<Vec<_>>().join(",\n");
        let shared = format!(
            "RangeId=NRange,ResourceId=NResource,SourceId=NSource,ReferencesComplete=NTexts,CollectedFrom=datetime({began}),CollectedUntil=datetime({began})"
        );
        let event = format!(
            "HasRecordId=true,RecordId=NPosition,EventPosition=NPosition,EventAt=datetime({began})-NHappened*1m"
        );
        for (table, own) in
            [("CulpritDeadlocksV1", event.as_str()), ("CulpritPublishedRangesV1", "PublicationId=NRange")]
        {
            self.append_from(template, table, names, &rows, &format!("{shared},{own}"));
        }
    }

    /// Which incidents the alarm about missing data names, as their database and their episode.
    async fn named_as_held_back(&self) -> Vec<(String, String)> {
        let named = format!(
            "{}\n| where Kind == {} and Value > 0 and isnotempty(Incident) | project ConnectionAlias,EpisodeId",
            self.alarm(1),
            text(HELD_BACK_INCIDENT)
        );
        let named = self.strings(named, &["ConnectionAlias", "EpisodeId"]).await;
        named.into_iter().map(|row| <[String; 2]>::try_from(row).unwrap().into()).collect()
    }
}

/// The deadlock that the cases copy.
async fn published_deadlock(emulator: &Arc<Emulator>) -> String {
    let (source, row) = crate::capture_fixtures::deadlocks::deadlock("UPDATE dbo.Orders SET Qty = 1".into());
    let catalog = SchemaCatalog::new().unwrap();
    let recovery = Recovery::capture("adx:test", catalog.digest(), source, vec![row], 6_109);
    let scenario = Scenario::new(recovery, emulator.clone()).await;
    scenario.dispatch(emulator).await;
    scenario.publish(emulator).await;
    scenario.range.manifest().range_id.clone()
}

/// What each alert tells, by the order in which the analyses arrived.
pub(super) async fn assert_arrivals(
    emulator: &Arc<Emulator>,
    template: &CommittedRange,
    description: &DerivedDiagnosisDescription,
    check: ArrivalCase,
) {
    let copies = Copies::new(emulator, "Arrivals", template, description);
    let deadlock = published_deadlock(emulator).await;
    let began = copies.now().await;
    let mut steps = vec![began.clone()];
    for step in 0..STEPS {
        copies.deliver(&began, &arriving(step));
        copies.deliver_deadlocks(&deadlock, &began, &deadlocks_arriving(step));
        steps.push(copies.now().await);
        let (database, episode) = held_back();
        let expected = if step == 0 { vec![(database.to_owned(), episode)] } else { vec![] };
        assert_eq!(copies.named_as_held_back().await, expected, "until its first record arrives");
    }
    copies.emulator.finished("the deliveries");
    match check {
        ArrivalCase::Incidents => {
            // The alarm looks back from now, so it comes first. Without the policy nothing can be asked by its arrival.
            assert_timeline(&copies, &steps).await;
            emulator.finished("the times of the incidents and the alarm");
            assert_ranked_alerts(&copies, &steps, Alert::Incidents, 0..STEPS).await;
            emulator.finished("the alerts about new incidents");
            assert_undated(&copies).await;
            emulator.finished("arrivals that nobody dated");
        }
        ArrivalCase::FirstFindingAlerts => assert_ranked_alerts(&copies, &steps, Alert::Findings, 0..1).await,
        ArrivalCase::LaterFindingAlerts => assert_ranked_alerts(&copies, &steps, Alert::Findings, 1..STEPS).await,
    }
    emulator.finished("the alerts about new findings");
}

async fn assert_timeline(copies: &Copies<'_>, steps: &[String]) {
    let name = copies.name;
    let began = &steps[0];
    let told = steps.windows(2).map(async |times| {
        let history = format!(
            "{name}NewIncidentWindow(datetime({}),datetime({}),datetime({})) | project ConnectionAlias,Number=tostring(tolong(Revision)),Current=tolower(tostring(ConfiguredRules))",
            steps[0], steps[1], times[1],
        );
        let [from, until] = [&times[0], &times[1]];
        let new =
            format!("{name}NewDeadlocks(datetime({from}),datetime({until}),datetime({until})) | project EventPosition");
        tokio::join!(
            copies.strings(history, &["ConnectionAlias", "Number", "Current"]),
            copies.strings(new, &["EventPosition"])
        )
    });
    for (step, (heads, deadlocks)) in join_all(told).await.into_iter().enumerate() {
        let heads = heads.into_iter().map(|row| (row[0].clone(), row[1].parse().unwrap(), row[2].parse().unwrap()));
        assert_heads_at(step, &heads.collect::<Vec<_>>());
        assert_new_deadlocks(step, deadlocks.into_iter().flatten().collect());
    }

    let goes_on = format!(
        "{name}IncidentWindow(datetime({began})-1d,now(),now()) | where isnotempty(GoesOnIn) | project ConnectionAlias,GoesOnAt"
    );
    let goes_on = copies.strings(goes_on, &["ConnectionAlias", "GoesOnAt"]).await;
    assert_goes_on(goes_on.into_iter().map(|row| <[String; 2]>::try_from(row).unwrap().into()).collect());

    let (database, first_seen, last_seen) = OVER;
    let over = format!(
        "{name}RecordedIncidentAlertsDuring({},datetime({began}),now()) | project Open=tolower(tostring(IsOpen)),First=tostring(datetime_diff(\"minute\",datetime({began}),SeenFrom)),Last=tostring(datetime_diff(\"minute\",datetime({began}),SeenUntil))",
        text(database)
    );
    let ((), over) = tokio::join!(assert_incident_alarm(copies), copies.strings(over, &["Open", "First", "Last"]));
    assert_eq!(over, [["false".to_owned(), first_seen.to_string(), last_seen.to_string()]], "it says that it's over");
}

/// Without the policy nobody knows when something arrived. Then no alert is raised, and the availability says why.
async fn assert_undated(copies: &Copies<'_>) {
    let emulator = copies.emulator;
    let dated = format!("{}UndatedArrivals(now())", copies.name);
    assert_eq!(count(emulator, &dated).await, 0);
    emulator.management(true, ".alter table CulpritPublishedRangesV1 policy ingestiontime false");
    let undated = Row { range_id: "0".repeat(64), read_ended: 0, ..arriving(0).remove(0) };
    copies.deliver(&copies.now().await, &[undated]);
    emulator.management(true, ".alter table CulpritPublishedRangesV1 policy ingestiontime true");
    assert_eq!(count(emulator, &dated).await, 1);
    let restored = Row { range_id: "1".repeat(64), read_ended: 0, ..arriving(0).remove(0) };
    copies.deliver(&copies.now().await, &[restored]);
    assert_eq!(count(emulator, &dated).await, 1, "new publications have dates again");
}

/// Both the labels and totals must describe the very same evaluation of the rolling alarm.
async fn assert_incident_alarm(copies: &Copies<'_>) {
    let query = format!(
        "{}\n| project Kind,ConnectionAlias,BothTimes=tostring(isnotempty(SeenFrom) and isnotempty(ArrivedAt)),Incidents=tostring(tolong(Value))",
        copies.alarm(0)
    );
    let rows = copies.strings(query, &["Kind", "ConnectionAlias", "BothTimes", "Incidents"]).await;
    let mut labels = Vec::new();
    let mut totals = BTreeMap::<String, (usize, usize)>::new();
    for row in rows {
        let [kind, alias, both, incidents] = <[String; 4]>::try_from(row).unwrap();
        if kind == NAMED_INCIDENT {
            labels.push((alias, both.eq_ignore_ascii_case("true")));
        }
        let (alarms, cases) = totals.entry(kind).or_default();
        *alarms += 1;
        *cases += incidents.parse::<usize>().unwrap();
    }
    assert_both_times(&labels);
    let (named, others) = alarms(0);
    assert_eq!(
        totals,
        BTreeMap::from([(NAMED_INCIDENT.to_owned(), (named, named)), (OTHER_INCIDENTS.to_owned(), (1, others))])
    );
}

/// Each alias goes through real resource selection, ranking and truncation in the installed function.
async fn assert_ranked_alerts(copies: &Copies<'_>, steps: &[String], alert: Alert, windows: std::ops::Range<usize>) {
    assert!(!windows.is_empty(), "each alert check must exercise at least one window");
    let name = copies.name;
    let function = match alert {
        Alert::Incidents => "NewIncidents",
        Alert::Findings => "NewHighFindings",
    };
    // Everything has arrived, and each question says until when. So no answer depends on the others.
    let asked = windows.flat_map(|step| databases().into_iter().map(move |database| (step, database)));
    let told = join_all(asked.map(async |(step, database)| {
        let (from, until) = (&steps[step], &steps[step + 1]);
        let told = format!(
            "{name}{function}({},datetime({from}),datetime({until}),datetime({until})) | order by Rank asc | project CaseId,Cases=tostring(Cases)",
            text(database)
        );
        (step, database, copies.strings(told, &["CaseId", "Cases"]).await)
    }));
    for (step, database, told) in told.await {
        let told = told.into_iter().map(|row| (row[0].clone(), row[1].parse().unwrap()));
        assert_told(database, step, alert, &told.collect::<Vec<_>>());
    }
}

/// Which findings each list has if several analyses tell of the same read or of the same cause.
pub(super) async fn assert_counting(
    emulator: &Emulator,
    template: &CommittedRange,
    description: &DerivedDiagnosisDescription,
) {
    let copies = Copies::new(emulator, "SeveralAnalyses", template, description);
    let (name, began) = (copies.name, copies.now().await);
    copies.deliver(&began, &several_analyses::published());
    let shown = join_all(several_analyses::databases().into_iter().map(async |database| {
        let day = format!("{},now()-1d,now(),now()", text(database));
        let answers = format!(
            "{name}AnswersAt({day}) | order by Rank asc | project CaseId,AnalysisId,Readings=tostring(Readings)"
        );
        let listed =
            async |list: &str| copies.strings(format!("{name}{list}({day}) | project CaseId"), &["CaseId"]).await;
        let (answers, findings, new) = tokio::join!(
            copies.strings(answers, &["CaseId", "AnalysisId", "Readings"]),
            listed("Findings"),
            listed("NewHighFindings")
        );
        (database, answers, [("Findings", findings), ("NewHighFindings", new)])
    }));
    for (database, answers, lists) in shown.await {
        let answers = answers.into_iter().map(|row| {
            let [case, analysis, readings] = <[String; 3]>::try_from(row).unwrap();
            (case, analysis, readings.parse().unwrap())
        });
        several_analyses::assert_counting(database, &answers.collect::<Vec<_>>());
        for (list, listed) in lists {
            several_analyses::assert_listed(database, list, listed.into_iter().flatten().collect());
        }
    }
}

/// Which incidents the status and the fleet count as open, and how the newest state of each one is shown.
pub(super) async fn assert_open_incidents(
    emulator: &Arc<Emulator>,
    template: &CommittedRange,
    description: &DerivedDiagnosisDescription,
) {
    let copies = Copies::new(emulator, "OpenIncidents", template, description);
    let (name, began) = (copies.name, copies.now().await);
    copies.deliver(&began, &open_incidents::published());
    for view in [IncidentView::StatusRows, IncidentView::FleetSummary] {
        let mut columns = vec!["Alias", "Active", "Uncertain", "WithoutNews", "Oldest"];
        let (call, reasons) = match view {
            IncidentView::StatusRows => {
                columns.extend(["NotShown", "First"]);
                (
                    "StatusRows(now(),30m)",
                    ",NotShown=tostring(UnselectedIncidentHeads),First=tostring(UnavailableFirstObservations)",
                )
            }
            IncidentView::FleetSummary => ("FleetSummary(now()-1d,now(),now(),30m)", ""),
        };
        let counted = format!(
            "{name}{call} | project Alias,Active=tostring(ActiveIncidents),Uncertain=tostring(UncertainIncidents),WithoutNews=tostring(IncidentsWithoutNews),Oldest=tostring(datetime_diff(\"minute\",datetime({began}),OldestNewsAt)){reasons}"
        );
        let counted = copies.strings(counted, &columns).await;
        let counted = counted.into_iter().map(|row| {
            let [active, uncertain, without_news] = [1, 2, 3].map(|cell| row[cell].parse().unwrap());
            let oldest_news = row[4].parse().ok();
            let [not_shown, without_first_record] =
                [5_usize, 6].map(|cell| row.get(cell).map(|value| value.parse().unwrap()));
            let counts = Counts { active, uncertain, not_shown, without_first_record, without_news, oldest_news };
            (row[0].clone(), counts)
        });
        view.assert_counted(&counted.collect::<Vec<_>>());
    }
    let heads = format!("{name}Heads({EVERY_EPISODE},now()) | project EpisodeId,Lifecycle");
    let heads = copies.strings(heads, &["EpisodeId", "Lifecycle"]).await;
    let heads = heads.into_iter().map(|row| <[String; 2]>::try_from(row).unwrap().into());
    open_incidents::assert_stand(&heads.collect::<Vec<_>>());
    copies.append(
        "CulpritIncidentsV1",
        "NCase:string,NServer:string",
        &format!("\"{}\",\"{}\"", open_incidents::at_the_server(), "5".repeat(64)),
        "RangeId=NServer,EpisodeId=NCase,Revision=todecimal(1),Lifecycle=\"active\",ResourceKind=\"instance\",ResourceId=NServer,HasDatabaseSelector=true,DatabaseSelector=NServer,RecordedAt=now(),CollectedUntil=now()",
    );
    let store = culprit_store_adx::evidence::AdxReadStore::new(emulator.clone()).unwrap();
    let manifest = template.manifest();
    open_incidents::assert_asked_for(&store, &manifest.contract, &manifest.source.target).await;
}

/// The shared cases about late sources, the state of a database and the alarm.
pub(super) async fn assert_rhythms(
    emulator: &Emulator,
    template: &CommittedRange,
    description: &DerivedDiagnosisDescription,
) {
    let copies = Copies::new(emulator, "Rhythms", template, description);
    let (name, counts) = (copies.name, written_counts(description));
    let columns = "NRange:string,NResource:string,NScope:string,NLogical:string,NName:string,NAgo:long,NJudged:string,NWhole:bool";
    for reads in published().chunks(200) {
        let rows = reads.iter().map(|read| {
            let (judged, whole) = read.judges.as_ref().map_or(("", true), |(judged, whole)| (judged.as_str(), *whole));
            format!(
                "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",{},\"{judged}\",{whole}",
                read.range_id,
                read.resource_id,
                read.source_id,
                read.logical_source_id,
                read.source_name,
                read.seconds_ago
            )
        });
        let rows = rows.collect::<Vec<_>>().join(",\n");
        let header = format!("replace_string(SourceDescription,{},{})", text(&counts), text(NO_COUNTS));
        let cut = format!("replace_string({header},{},{})", text(COMPLETE), text(CUT_SHORT));
        let at = "now()-NAgo*1s";
        copies.append(
            "CulpritPublishedRangesV1",
            columns,
            &rows,
            &format!(
                "RangeId=NRange,PublicationId=NRange,ResourceId=NResource,SourceId=NScope,LogicalSourceId=NLogical,SourceName=NName,CollectedFrom={at},CollectedUntil={at},SourceDescription=iff(NWhole,{header},{cut}),HasJudgedSourceId=isnotempty(NJudged),JudgedSourceId=NJudged,JudgedReadUntil=iff(isempty(NJudged),datetime(null),{at})"
            ),
        );
    }
    let three =
        |rows: Vec<Vec<String>>| rows.into_iter().map(|row| <[String; 3]>::try_from(row).unwrap()).collect::<Vec<_>>();
    let states = format!("{name}SourceStates(now(),30m) | project ResourceId,LogicalSourceId,State");
    assert_states(&three(copies.strings(states, &["ResourceId", "LogicalSourceId", "State"]).await));

    let statuses = format!(
        "{name}StatusRows(now(),30m) | project ResourceId,State,Late=strcat_array(LateSources,\",\"),Unjudged=strcat_array(UnjudgedSources,\",\")"
    );
    let names = |names: &str| names.split(',').filter(|name| !name.is_empty()).map(Into::into).collect::<Vec<_>>();
    let statuses = copies.strings(statuses, &["ResourceId", "State", "Late", "Unjudged"]).await;
    let statuses = statuses.iter().map(|row| (row[0].clone(), row[1].clone(), names(&row[2]), names(&row[3])));
    assert_statuses(&statuses.collect::<Vec<_>>());

    let raised = format!("{}\n| where Value > 0 | project ResourceId,LogicalSourceId,Kind", copies.alarm(1));
    assert_alarms(&three(copies.strings(raised, &["ResourceId", "LogicalSourceId", "Kind"]).await));
}
