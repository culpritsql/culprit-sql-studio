//! ClickHouse query models use the same eligible publication and Gold views as ordinary readers.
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

const PLUGIN: &str = "grafana-clickhouse-datasource";

pub(super) fn assets(binding: &QueryHelperBinding) -> Result<OperatorDeploymentAssets> {
    operators::configured(
        binding,
        PLUGIN,
        |panel| model(panel_query(&binding.policy.name, panel), operators::DASHBOARD_ROW_LIMIT),
        |alert| model(alert_query(&binding.policy.name, alert), operators::ALERT_ROW_LIMIT),
    )
}
fn model(query: String, rows: u32) -> Value {
    json!({"refId": "A", "editorType": "sql", "queryType": "table",
        "rawSql": format!("{query} SETTINGS max_execution_time={},max_result_rows={rows},max_result_bytes={},result_overflow_mode='throw'", operators::QUERY_TIMEOUT_SECONDS, operators::QUERY_RESULT_BYTES)})
}
fn panel_query(n: &str, panel: OperatorPanel) -> String {
    // Grafana supplies numeric Unix milliseconds. No untrusted resource text is interpolated into SQL.
    let window = "from=fromUnixTimestamp64Milli(${__from}),until=fromUnixTimestamp64Milli(${__to}),asof=now64(9,'UTC')";
    let query = match panel {
        OperatorPanel::Resources => {
            format!("SELECT * FROM {n}Resources(asof=now64(9,'UTC')) ORDER BY Alias,SourceId,CollectedUntil DESC")
        }
        OperatorPanel::Collection => format!(
            "SELECT * FROM {n}CollectionStatus(asof=now64(9,'UTC'),max_age_seconds={}) ORDER BY CollectedUntil DESC,SourceId",
            operators::OBSERVATION_MAX_AGE_SECONDS
        ),
        OperatorPanel::Availability => format!(
            "SELECT * FROM {n}StatusRows(asof=now64(9,'UTC'),max_age_seconds={}) ORDER BY Alias,SourceId",
            operators::OBSERVATION_MAX_AGE_SECONDS
        ),
        OperatorPanel::Incidents => {
            format!("SELECT * FROM {n}IncidentWindow({window}) ORDER BY OriginalRecordedAt DESC,EpisodeId")
        }
        OperatorPanel::History => {
            format!("SELECT * FROM {n}HistoryWindow({window}) ORDER BY OriginalRecordedAt DESC,EpisodeId,Revision DESC")
        }
        OperatorPanel::Findings => format!(
            "SELECT * FROM {n}FindingWindow({window}) WHERE Severity='high' AND Actionability IN ('needs-attention','optional-improvement') AND NOT Inactive ORDER BY OriginalObservedUntil DESC,InterpretationRecordedAt DESC,FindingId LIMIT 1 BY CaseId"
        ),
        OperatorPanel::Changes => {
            format!("SELECT * FROM {n}ChangeWindow({window}) ORDER BY OriginalObservedUntil DESC,ChangeId")
        }
        OperatorPanel::Deadlocks => {
            format!("SELECT * FROM {n}DeadlockWindow({window}) ORDER BY EventAt DESC,EventPosition")
        }
    };
    format!("{query} LIMIT {}", operators::DASHBOARD_ROW_LIMIT)
}
fn alert_query(n: &str, alert: OperatorAlert) -> String {
    let window = format!(
        "from=now64(9,'UTC')-INTERVAL {} SECOND,until=now64(9,'UTC'),asof=now64(9,'UTC')",
        operators::NOTIFICATION_WINDOW_SECONDS
    );
    match alert {
        OperatorAlert::IncidentRecorded => incident_query(n, &window),
        OperatorAlert::DeadlockRecorded => format!(
            r#"SELECT N.ConnectionAlias AS ConnectionAlias,D.ResourceId AS ResourceId,D.SourceId AS SourceId,D.EventPosition AS EventPosition,{happened} AS HappenedAt,{arrived} AS ArrivedAt,toFloat64(1) AS Value
FROM {n}NewDeadlocks({window}) AS D ANY LEFT JOIN {n}Names(asof=now64(9,'UTC')) AS N ON D.ResourceId=N.ResourceId"#,
            happened = if_late("D.EventAt"),
            arrived = if_late("D.ArrivedAt"),
        ),
        OperatorAlert::DataUnavailable => availability_query(n),
    }
}
/// One of both times, if they are so far apart that a reader has to know them.
fn if_late(time: &str) -> String {
    format!(
        "if(dateDiff('second',D.EventAt,D.ArrivedAt)>{BOTH_TIMES_AFTER_SECONDS},formatDateTime({time},'%Y-%m-%d %H:%i:%S UTC','UTC'),'')"
    )
}
/// One row for each of the worst new incidents, and one for all others with their number.
fn incident_query(n: &str, window: &str) -> String {
    let named =
        operators::INCIDENT_LABELS.map(|label| format!("if(N.IsNamed,toString(N.{label}),'') AS {label}")).join(",");
    format!(
        r#"WITH New AS (SELECT *,'incident' AS Kind FROM {n}NewIncidentWindow({window})),
Ranked AS (SELECT *,row_number() OVER (ORDER BY {WORST_FIRST})<={MOST_NEW_CASES} AS IsNamed FROM New)
SELECT {named},if(N.IsNamed,'{named_kind}','{others}') AS Kind,toFloat64(count()) AS Value FROM Ranked AS N GROUP BY {labels},Kind"#,
        labels = operators::INCIDENT_LABELS.join(","),
        named_kind = operators::NAMED_INCIDENT,
        others = operators::OTHER_INCIDENTS,
    )
}
fn names(values: &[&str]) -> String {
    values.iter().map(|value| format!("'{value}'")).collect::<Vec<_>>().join(",")
}
fn quiet() -> String {
    format!("State IN ({})", names(&QUIET_STATES))
}
/// The rows of a database's status that somebody has to look at.
pub(super) fn missing_data() -> String {
    format!("NOT {} OR notEmpty(LateSources)", quiet())
}
/// Only what is missing raises the alarm. An analysis that judges a part of the outputs is the normal case, a source that
/// nobody reads any more stays in the dashboard, and one that another server delivers now isn't missing.
fn availability_query(n: &str) -> String {
    format!(
        r#"WITH Sources AS (SELECT * FROM {n}SourceStates(asof=now64(9,'UTC'),max_age_seconds={age}) WHERE IsRegular),
Collection AS (SELECT * FROM Sources WHERE SourceName NOT IN ({local})),
States AS (
    SELECT ResourceId,LogicalSourceId,'' AS EpisodeId,'' AS Incident,'diagnosis' AS Kind,toFloat64(NOT {quiet}) AS Value FROM {n}StatusRows(asof=now64(9,'UTC'),max_age_seconds={age})
    UNION ALL SELECT ResourceId,LogicalSourceId,'' AS EpisodeId,'' AS Incident,'collection' AS Kind,toFloat64(State='stale') AS Value FROM Collection
    UNION ALL SELECT ResourceId,'' AS LogicalSourceId,EpisodeId,Incident,'{held_back}' AS Kind,toFloat64(1) AS Value FROM {n}HeldBackIncidents(asof=now64(9,'UTC')) WHERE LastRecordedAt>=now64(9,'UTC')-INTERVAL {NEWS_HOURS} HOUR
    UNION ALL SELECT ResourceId,'' AS LogicalSourceId,'' AS EpisodeId,'' AS Incident,'diagnosis-unavailable' AS Kind,toFloat64(1) AS Value FROM Collection
        WHERE ResourceKind='database' AND State!='no-longer-read' AND isNotNull(UsualSeconds) AND ResourceId NOT IN (SELECT ResourceId FROM Sources WHERE SourceName='{analyses}')
    UNION ALL SELECT '' AS ResourceId,'' AS LogicalSourceId,'' AS EpisodeId,'' AS Incident,'namespace-unavailable' AS Kind,toFloat64(1) AS Value WHERE (SELECT count() FROM Sources)=0
    UNION ALL SELECT '' AS ResourceId,'' AS LogicalSourceId,'' AS EpisodeId,'' AS Incident,'acquisition-unavailable' AS Kind,toFloat64(1) AS Value WHERE (SELECT count() FROM Collection)=0 AND (SELECT count() FROM Sources)>0
)
SELECT any(ifNull(N.ConnectionAlias,'')) AS ConnectionAlias,S.ResourceId AS ResourceId,S.LogicalSourceId AS LogicalSourceId,S.EpisodeId AS EpisodeId,S.Incident AS Incident,S.Kind AS Kind,max(S.Value) AS Value
FROM States AS S ANY LEFT JOIN {n}Names(asof=now64(9,'UTC')) AS N ON S.ResourceId=N.ResourceId GROUP BY ResourceId,LogicalSourceId,EpisodeId,Incident,Kind"#,
        age = operators::OBSERVATION_MAX_AGE_SECONDS,
        quiet = quiet(),
        held_back = operators::HELD_BACK_INCIDENT,
        local = names(&LOCAL_SOURCES),
        analyses = DERIVED_DIAGNOSIS_SOURCE,
    )
}
