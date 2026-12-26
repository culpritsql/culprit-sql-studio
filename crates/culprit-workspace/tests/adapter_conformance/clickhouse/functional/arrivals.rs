//! The SQL half of the shared cases about what arrived.
use super::{source_rhythm::installed, *};
use crate::adapter_conformance::arrivals::{
    Alert, BEGAN, OVER, Row, Rules, STEPS, alarms, arriving, assert_told, databases,
};
use culprit_evidence::analytical::query_helpers::operators::{NAMED_INCIDENT, OTHER_INCIDENTS};

const TABLES: [&str; 3] = ["CulpritPublishedRangesV1", "CulpritIncidentsV1", "CulpritFindingsV1"];

/// The copies of one published analysis, as they arrive now. `began` is the second in which the cases begin.
fn deliver(server: &Server, template: &str, began: i64, rows: &[Row]) {
    let rows = rows.iter().map(|row| {
        let (rules, tables) = match row.rules {
            Rules::Current => ("", ""),
            Rules::Others => ("rules of another version", ""),
            Rules::BeforeTheUpdate => ("rules of another version", "0000"),
        };
        format!(
            "('{}','{}','{}','{}',{},'{}',{},'{}',{},'{rules}','{tables}')",
            row.range_id,
            row.resource_id,
            row.alias,
            row.judged_source_id,
            began - i64::from(row.read_ended) * 60,
            row.case_id,
            row.revision,
            row.lifecycle,
            row.score
        )
    });
    let rows = rows.collect::<Vec<_>>().join(",");
    let shared = "R.1 AS RangeId,R.2 AS ResourceId,R.3 AS ConnectionAlias,Ended AS JudgedReadUntil,Ended AS CollectedFrom,Ended AS CollectedUntil,if(R.11='',P.SchemaDigest,R.11) AS SchemaDigest,if(R.11='',P.ContractId,R.11) AS ContractId";
    let analysis = "R.1 AS AnalysisId,if(R.10='',P.RulesVersion,R.10) AS RulesVersion,R.6 AS CaseId,toFloat64(R.9) AS Score,Ended AS OriginalObservedUntil";
    let first_seen = began - i64::from(BEGAN) * 60;
    let text = |seconds: &str| format!("formatDateTime(toDateTime64({seconds},9,'UTC'),'%Y-%m-%dT%H:%i:%SZ','UTC')");
    let own = [
        "R.1 AS PublicationId,R.4 AS JudgedSourceId,now64(9) AS ArrivedAt".to_owned(),
        format!(
            "{analysis},Ended AS OriginalObservedFrom,R.6 AS EpisodeId,R.7 AS Revision,concat(R.6,toString(R.7)) AS RevisionId,R.8 AS Lifecycle,Ended AS OriginalRecordedAt,{} AS NativeFirstSeenAt,{} AS NativeLastSeenAt",
            text(&first_seen.to_string()),
            text("R.5")
        ),
        format!(
            "{analysis},Ended-INTERVAL 1 HOUR AS OriginalObservedFrom,concat(R.1,'/finding') AS FindingId,'high' AS Severity,'needs-attention' AS Actionability,false AS Inactive"
        ),
    ];
    // The publication arrives last, as it does when the collector delivers.
    for (table, own) in TABLES.iter().zip(own).rev() {
        server.send(
            &format!(
                "INSERT INTO {table} WITH toDateTime64(R.5,9,'UTC') AS Ended SELECT P.* REPLACE({shared},{own}) FROM (SELECT * FROM {table} WHERE RangeId='{template}') AS P CROSS JOIN (SELECT arrayJoin([{rows}]) AS R) AS N"
            ),
            &[],
            60,
        );
    }
}

async fn number(server: &Server, query: &str) -> i64 {
    server.values(format!("SELECT {query} AS N"), BTreeMap::new(), &[("N", "Int64")]).await[0][0].as_i64().unwrap()
}

/// What each alert says about each database after each step.
async fn assert_all_told(server: &Server, steps: &[i64; STEPS + 1]) {
    for database in databases() {
        for (step, times) in steps.windows(2).enumerate() {
            for (alert, view) in [(Alert::Incidents, "NewIncidents"), (Alert::Findings, "NewHighFindings")] {
                let [from, until] = [times[0], times[1]].map(|at| format!("fromUnixTimestamp64Nano({at})"));
                let query = format!(
                    "SELECT CaseId,toUInt64(Cases) AS Cases FROM Pilot{view}(resource='{database}',from={from},until={until},asof={until}) ORDER BY Rank"
                );
                let told = server.values(query, BTreeMap::new(), &[("CaseId", "String"), ("Cases", "UInt64")]).await;
                let told = told.iter().map(|row| (row[0].as_str().unwrap().to_owned(), row[1].as_u64().unwrap()));
                assert_told(database, step, alert, &told.collect::<Vec<_>>());
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn an_alert_tells_once_what_arrived_whenever_it_happened() {
    let server = Server::new();
    let installed = installed(&server).await;
    let began = number(&server, "toInt64(toUnixTimestamp(now()))").await;
    let now = "toInt64(toUnixTimestamp64Nano(now64(9)))";
    let mut steps = [number(&server, now).await; STEPS + 1];
    for step in 0..STEPS {
        deliver(&server, &installed.template, began, &arriving(step));
        steps[step + 1] = number(&server, now).await;
    }

    let rule = &installed.assets.operator.alerts["groups"][0]["rules"][0]["data"][0]["model"]["rawSql"];
    let (alarm, settings) = rule.as_str().unwrap().rsplit_once(" SETTINGS ").unwrap();
    let sums = format!(
        "SELECT Kind,toUInt64(count()) AS Alarms,toUInt64(sum(Value)) AS Incidents FROM ({alarm}) GROUP BY Kind ORDER BY Kind SETTINGS {settings}"
    );
    let columns = [("Kind", "String"), ("Alarms", "UInt64"), ("Incidents", "UInt64")];
    // The copied analysis has an incident too.
    let (named, others) = alarms(1);
    let expected =
        [[json!(NAMED_INCIDENT), json!(named), json!(named)], [json!(OTHER_INCIDENTS), json!(1), json!(others)]];
    assert_eq!(server.values(sums, BTreeMap::new(), &columns).await, expected);

    let (database, first_seen, last_seen) = OVER;
    let over = format!(
        "SELECT IsOpen,toInt64({began}-toUnixTimestamp(SeenFrom)) AS First,toInt64({began}-toUnixTimestamp(SeenUntil)) AS Last FROM PilotRecordedIncidentAlertsDuring(resource='{database}',window_from=fromUnixTimestamp64Nano({}),window_until=now64(9))",
        steps[0]
    );
    let columns = [("IsOpen", "Bool"), ("First", "Int64"), ("Last", "Int64")];
    let over = server.values(over, BTreeMap::new(), &columns).await;
    assert_eq!(over, [[json!(false), json!(first_seen * 60), json!(last_seen * 60)]], "it says that it's over");

    assert_all_told(&server, &steps).await;
    // The first arrival stays the first when the server merges the parts.
    for table in TABLES {
        server.execute(&format!("OPTIMIZE TABLE {table} FINAL"));
    }
    assert_all_told(&server, &steps).await;
}
