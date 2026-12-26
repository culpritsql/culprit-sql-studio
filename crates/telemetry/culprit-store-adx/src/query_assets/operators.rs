//! ADX query models for an existing Grafana data source. All rows still enter through namespace eligibility.
use culprit_evidence::analytical::{
    arrivals::{BOTH_TIMES_AFTER_SECONDS, NEWS_HOURS},
    query_helpers::{
        QueryHelperBinding,
        operators::{self, OperatorAlert, OperatorDeploymentAssets, OperatorPanel, QUIET_STATES},
    },
    ranked_answers::{MOST_NEW_CASES, WORST_FIRST},
    source_rhythm::LOCAL_SOURCES,
};
use culprit_model::Result;
use culprit_protocol::derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE;
use serde_json::{Value, json};

const PLUGIN: &str = "grafana-azure-data-explorer-datasource";

pub(super) fn assets(binding: &QueryHelperBinding) -> Result<OperatorDeploymentAssets> {
    operators::configured(
        binding,
        PLUGIN,
        |panel| model(panel_query(&binding.policy.name, panel), operators::DASHBOARD_ROW_LIMIT),
        |alert| model(alert_query(&binding.policy.name, alert), operators::ALERT_ROW_LIMIT),
    )
}
fn model(query: String, rows: u32) -> Value {
    json!({"refId": "A", "query": format!("set truncationmaxrecords={rows};\nset truncationmaxsize={};\n{query}", operators::QUERY_RESULT_BYTES),
        "clusterUri": "", "database": "", "resultFormat": "table", "rawMode": true, "querySource": "raw", "queryType": "KQL"})
}
fn panel_query(n: &str, panel: OperatorPanel) -> String {
    let window = "$__timeFrom,$__timeTo,now()";
    let query = match panel {
        OperatorPanel::Resources => {
            format!("{n}Resources(now()) | order by Alias asc,SourceId asc,CollectedUntil desc")
        }
        OperatorPanel::Collection => format!(
            "{n}CollectionStatus(now(),{}s) | order by CollectedUntil desc,SourceId asc",
            operators::OBSERVATION_MAX_AGE_SECONDS
        ),
        OperatorPanel::Availability => format!(
            "{n}StatusRows(now(),{}s) | order by Alias asc,SourceId asc",
            operators::OBSERVATION_MAX_AGE_SECONDS
        ),
        OperatorPanel::Incidents => {
            format!("{n}IncidentWindow({window}) | order by OriginalRecordedAt desc,EpisodeId asc")
        }
        OperatorPanel::History => {
            format!("{n}HistoryWindow({window}) | order by OriginalRecordedAt desc,EpisodeId asc,Revision desc")
        }
        OperatorPanel::Findings => format!(
            "{n}FindingWindow({window}) | where Severity == \"high\" and Actionability in (\"needs-attention\",\"optional-improvement\") and not(Inactive) | order by CaseId asc,OriginalObservedUntil desc,InterpretationRecordedAt desc,FindingId asc | where row_number(1,CaseId != prev(CaseId)) == 1 | order by OriginalObservedUntil desc,CaseId asc"
        ),
        OperatorPanel::Changes => {
            format!("{n}ChangeWindow({window}) | order by OriginalObservedUntil desc,ChangeId asc")
        }
        OperatorPanel::Deadlocks => format!("{n}DeadlockWindow({window}) | order by EventAt desc,EventPosition asc"),
    };
    format!("{query} | take {}", operators::DASHBOARD_ROW_LIMIT)
}
fn alert_query(n: &str, alert: OperatorAlert) -> String {
    let window = operators::NOTIFICATION_WINDOW_SECONDS;
    match alert {
        OperatorAlert::IncidentRecorded => incident_query(n, window),
        OperatorAlert::DeadlockRecorded => format!(
            r#"{n}NewDeadlocks(ago({window}s),now(),now())
| join kind=leftouter ({n}Names(now())) on ResourceId
| extend IsLate=datetime_diff("second",ArrivedAt,EventAt) > {BOTH_TIMES_AFTER_SECONDS}
| project ConnectionAlias,ResourceId,SourceId,EventPosition,HappenedAt=iff(IsLate,{happened},""),ArrivedAt=iff(IsLate,{arrived},""),Value=1.0"#,
            happened = shown("EventAt"),
            arrived = shown("ArrivedAt"),
        ),
        OperatorAlert::DataUnavailable => availability_query(n),
    }
}
fn shown(time: &str) -> String {
    format!(r#"strcat(format_datetime({time},"yyyy-MM-dd HH:mm:ss")," UTC")"#)
}
/// One row for each of the worst new incidents, and one for all others with their number.
fn incident_query(n: &str, window: u32) -> String {
    let named =
        operators::INCIDENT_LABELS.map(|label| format!("{label}=iff(IsNamed,tostring({label}),\"\")")).join(",");
    format!(
        r#"{n}NewIncidentWindow(ago({window}s),now(),now())
| extend Kind="incident"
| order by {WORST_FIRST}
| extend IsNamed=row_number() <= {MOST_NEW_CASES}
| summarize Value=todouble(count()) by {named},Kind=iff(IsNamed,"{named_kind}","{others}")"#,
        named_kind = operators::NAMED_INCIDENT,
        others = operators::OTHER_INCIDENTS,
    )
}
fn names(values: &[&str]) -> String {
    values.iter().map(|value| format!("\"{value}\"")).collect::<Vec<_>>().join(",")
}
fn quiet() -> String {
    format!("State in ({})", names(&QUIET_STATES))
}
/// The rows of a database's status that somebody has to look at.
pub(super) fn missing_data() -> String {
    format!("not({}) or array_length(LateSources) > 0", quiet())
}
/// Only what is missing raises the alarm. An analysis that judges a part of the outputs is the normal case, a source that
/// nobody reads any more stays in the dashboard, and one that another server delivers now isn't missing.
fn availability_query(n: &str) -> String {
    format!(
        r#"let States=materialize({n}SourceStates(now(),{age}s) | where IsRegular);
let Collection=States | where SourceName !in ({local});
let Diagnosed=States | where SourceName == "{analyses}" | project ResourceId;
union
({n}StatusRows(now(),{age}s) | project ResourceId,LogicalSourceId,Kind="diagnosis",Value=iff({quiet},0.0,1.0)),
(Collection | project ResourceId,LogicalSourceId,Kind="collection",Value=iff(State == "stale",1.0,0.0)),
(Collection | where ResourceKind == "database" and State != "no-longer-read" and isnotnull(UsualSeconds) | join kind=leftanti Diagnosed on ResourceId | project ResourceId,LogicalSourceId="",Kind="diagnosis-unavailable",Value=1.0),
({n}HeldBackIncidents(now()) | where LastRecordedAt >= now()-{NEWS_HOURS}h | project ResourceId,LogicalSourceId="",EpisodeId,Incident,Kind="{held_back}",Value=1.0),
(print ResourceId="",LogicalSourceId="",Kind="namespace-unavailable",Value=1.0 | where toscalar(States | count) == 0),
(print ResourceId="",LogicalSourceId="",Kind="acquisition-unavailable",Value=1.0 | where toscalar(Collection | count) == 0 and toscalar(States | count) > 0),
(print ResourceId="",LogicalSourceId="",Kind="arrival-time-unavailable",Value=1.0 | where toscalar({n}UndatedArrivals(now()) | count) > 0)
| summarize Value=max(Value) by ResourceId,LogicalSourceId,EpisodeId,Incident,Kind
| join kind=leftouter ({n}Names(now())) on ResourceId
| project ConnectionAlias,ResourceId,LogicalSourceId,EpisodeId,Incident,Kind,Value"#,
        age = operators::OBSERVATION_MAX_AGE_SECONDS,
        quiet = quiet(),
        held_back = operators::HELD_BACK_INCIDENT,
        local = names(&LOCAL_SOURCES),
        analyses = DERIVED_DIAGNOSIS_SOURCE,
    )
}
