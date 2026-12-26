//! The KQL half of the shared cases about what arrived, and of those about late sources. The copies have a recovery store
//! of their own, so nothing else in the emulator's tables belongs to them.
use super::*;
use crate::adapter_conformance::{
    arrivals::{Alert, BEGAN, OVER, Row, Rules, STEPS, alarms, arriving, assert_told, databases},
    source_rhythm::{
        COMPLETE, CUT_SHORT, NO_COUNTS, assert_alarms, assert_states, assert_statuses, published, written_counts,
    },
};
use culprit_evidence::analytical::query_helpers::{
    QueryHelperAssets,
    operators::{NAMED_INCIDENT, OTHER_INCIDENTS},
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

const TABLES: [&str; 3] = ["CulpritPublishedRangesV1", "CulpritIncidentsV1", "CulpritFindingsV1"];

fn text(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

/// The views of the cases, which begin with one published analysis of the range `template`.
struct Copies<'a> {
    emulator: &'a Emulator,
    template: String,
    name: &'static str,
    store: String,
    assets: QueryHelperAssets,
}
impl<'a> Copies<'a> {
    fn new(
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
            emulator.management(true, command);
        }
        Self { emulator, template: template.manifest().range_id.clone(), name, store, assets }
    }

    /// Appends a copy of the template's row in `table` for each of `rows`, with other values in some columns.
    fn append(&self, table: &str, names: &str, rows: &str, replaced: &str) {
        let added = names.split(',').map(|column| column.split(':').next().unwrap()).collect::<Vec<_>>().join(",");
        self.emulator.management(
            true,
            &format!(
                ".append {table} <|\nlet Rows=datatable({names})[{rows}];\n{table} | where RangeId == {} | take 1 | extend CulpritJoin=1\n| join kind=inner (Rows | extend CulpritJoin=1) on CulpritJoin\n| extend RecoveryStoreId={},{replaced}\n| project-away {added},CulpritJoin,CulpritJoin1",
                text(&self.template),
                text(&self.store)
            ),
        );
    }

    async fn strings(&self, query: String, names: &[&str]) -> Vec<Vec<String>> {
        let columns = names.iter().map(|name| Column { column_name: (*name).into(), column_type: "string".into() });
        let rows = self.emulator.values(query, BTreeMap::new(), columns.collect()).await;
        let texts = |row: Vec<Value>| row.iter().map(|cell| cell.as_str().unwrap().to_owned()).collect();
        rows.into_iter().map(texts).collect()
    }

    fn alarm(&self, number: usize) -> &str {
        let rule = &self.assets.operator.alerts["groups"][0]["rules"][number];
        rule["data"][0]["model"]["query"].as_str().unwrap()
    }

    async fn now(&self) -> String {
        self.strings("print Now=tostring(now())".into(), &["Now"]).await.remove(0).remove(0)
    }

    /// Lets the copies arrive now. `began` is the time at which the cases begin.
    fn deliver(&self, began: &str, rows: &[Row]) {
        let names = "NRange:string,NResource:string,NAlias:string,NSource:string,NEnded:long,NCase:string,NRevision:long,NLifecycle:string,NScore:real,NRules:string,NTables:string";
        let rows = rows.iter().map(|row| {
            let (rules, tables) = match row.rules {
                Rules::Current => ("", ""),
                Rules::Others => ("rules of another version", ""),
                Rules::BeforeTheUpdate => ("rules of another version", "0000"),
            };
            format!(
                "\"{}\",\"{}\",\"{}\",\"{}\",{},\"{}\",{},\"{}\",{}.0,\"{rules}\",\"{tables}\"",
                row.range_id,
                row.resource_id,
                row.alias,
                row.judged_source_id,
                row.read_ended,
                row.case_id,
                row.revision,
                row.lifecycle,
                row.score
            )
        });
        let rows = rows.collect::<Vec<_>>().join(",\n");
        let ended = format!("datetime({began})-NEnded*1m");
        let shared = format!(
            "RangeId=NRange,ResourceId=NResource,ConnectionAlias=NAlias,JudgedReadUntil={ended},CollectedFrom={ended},CollectedUntil={ended},SchemaDigest=iff(isempty(NTables),SchemaDigest,NTables),ContractId=iff(isempty(NTables),ContractId,NTables)"
        );
        let analysis = format!(
            "AnalysisId=NRange,RulesVersion=iff(isempty(NRules),RulesVersion,NRules),CaseId=NCase,Score=NScore,OriginalObservedUntil={ended}"
        );
        let at = |time: &str| format!("format_datetime({time},\"yyyy-MM-ddTHH:mm:ssZ\")");
        let own = [
            "PublicationId=NRange,HasJudgedSourceId=true,JudgedSourceId=NSource".to_owned(),
            format!(
                "{analysis},OriginalObservedFrom={ended},EpisodeId=NCase,Revision=todecimal(NRevision),RevisionId=strcat(NCase,tostring(NRevision)),Lifecycle=NLifecycle,OriginalRecordedAt={ended},NativeFirstSeenAt={},NativeLastSeenAt={}",
                at(&format!("datetime({began})-{BEGAN}m")),
                at(&ended)
            ),
            format!(
                "{analysis},OriginalObservedFrom={ended}-1h,FindingId=strcat(NRange,\"/finding\"),Severity=\"high\",Actionability=\"needs-attention\",Inactive=false"
            ),
        ];
        // The publication arrives last, as it does when the collector delivers.
        for (table, own) in TABLES.iter().zip(own).rev() {
            self.append(table, names, &rows, &format!("{shared},{own}"));
        }
    }
}

/// What each alert tells, by the order in which the analyses arrived.
pub(super) async fn assert_arrivals(
    emulator: &Emulator,
    template: &CommittedRange,
    description: &DerivedDiagnosisDescription,
) {
    let copies = Copies::new(emulator, "Arrivals", template, description);
    let name = copies.name;
    let began = copies.now().await;
    let mut steps = vec![began.clone()];
    for step in 0..STEPS {
        copies.deliver(&began, &arriving(step));
        steps.push(copies.now().await);
    }

    let sums = format!(
        "{}\n| summarize Alarms=tostring(count()),Incidents=tostring(tolong(sum(Value))) by Kind | order by Kind asc | project Kind,Alarms,Incidents",
        copies.alarm(0)
    );
    let (named, others) = alarms(0);
    let expected = [
        [NAMED_INCIDENT.to_owned(), named.to_string(), named.to_string()],
        [OTHER_INCIDENTS.to_owned(), "1".to_owned(), others.to_string()],
    ];
    assert_eq!(copies.strings(sums, &["Kind", "Alarms", "Incidents"]).await, expected);

    let (database, first_seen, last_seen) = OVER;
    let over = format!(
        "{name}RecordedIncidentAlertsDuring({},datetime({began}),now()) | project Open=tostring(IsOpen),First=tostring(datetime_diff(\"minute\",datetime({began}),SeenFrom)),Last=tostring(datetime_diff(\"minute\",datetime({began}),SeenUntil))",
        text(database)
    );
    let over = copies.strings(over, &["Open", "First", "Last"]).await;
    assert_eq!(over, [["false".to_owned(), first_seen.to_string(), last_seen.to_string()]], "it says that it's over");

    for database in databases() {
        for (step, times) in steps.windows(2).enumerate() {
            for (alert, function) in [(Alert::Incidents, "NewIncidents"), (Alert::Findings, "NewHighFindings")] {
                let told = format!(
                    "{name}{function}({},datetime({}),datetime({}),datetime({})) | order by Rank asc | project CaseId,Cases=tostring(Cases)",
                    text(database),
                    times[0],
                    times[1],
                    times[1]
                );
                let told = copies.strings(told, &["CaseId", "Cases"]).await;
                let told = told.into_iter().map(|row| (row[0].clone(), row[1].parse().unwrap()));
                assert_told(database, step, alert, &told.collect::<Vec<_>>());
            }
        }
    }
    // Without the policy nobody knows when something arrived. Then no alert is raised, and the availability says why.
    let dated = format!("{name}UndatedArrivals(now())");
    assert_eq!(count(emulator, &dated).await, 0);
    emulator.management(true, ".alter table CulpritPublishedRangesV1 policy ingestiontime false");
    let undated = Row { range_id: "0".repeat(64), read_ended: 0, ..arriving(0).remove(0) };
    copies.deliver(&copies.now().await, &[undated]);
    emulator.management(true, ".alter table CulpritPublishedRangesV1 policy ingestiontime true");
    assert_eq!(count(emulator, &dated).await, 1);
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

    let raised = format!("{}\n| where Value > 0 | project ResourceId,LogicalSourceId,Kind", copies.alarm(2));
    assert_alarms(&three(copies.strings(raised, &["ResourceId", "LogicalSourceId", "Kind"]).await));
}
