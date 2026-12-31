//! The SQL half of the shared cases about what arrived.
use super::{
    source_rhythm::{Installed, installed},
    *,
};
use crate::adapter_conformance::arrivals::{
    Alert, DeadlockRow, OVER, Row, Rules, STEPS, alarms, arriving, assert_both_times, assert_goes_on, assert_heads_at,
    assert_new_deadlocks, assert_told, databases, deadlocks_arriving, held_back,
};
use culprit_evidence::analytical::query_helpers::operators::{HELD_BACK_INCIDENT, NAMED_INCIDENT, OTHER_INCIDENTS};
use futures_util::future::join_all;

const TABLES: [&str; 3] = ["CulpritPublishedRangesV1", "CulpritIncidentsV1", "CulpritFindingsV1"];

/// The copies of one published analysis, as they arrive now. `began` is the second in which the cases begin.
pub(super) fn deliver(server: &Server, template: &str, began: i64, rows: &[Row]) {
    let written = |row: &Row| {
        let (rules, tables) = match row.rules {
            Rules::Current => ("", ""),
            Rules::Others => ("rules of another version", ""),
            Rules::ForeignArchive => ("rules of another version", "0000"),
        };
        format!(
            "('{}','{}','{}','{}',{},'{}',{},'{}',{},'{rules}','{tables}','{}',{},{},{},'{}',{},'{}','{}',{},{},'{}')",
            row.range_id,
            row.resource_id,
            row.alias,
            row.judged_source_id,
            began - i64::from(row.read_ended) * 60,
            row.case_id,
            row.revision,
            row.lifecycle,
            row.score,
            row.severity,
            row.is_whole,
            row.place,
            row.cases,
            row.analysis_id,
            began - i64::from(row.recorded) * 60,
            row.check,
            json!(row.conclusive_checks),
            began - i64::from(row.seen[0]) * 60,
            began - i64::from(row.seen[1]) * 60,
            row.goes_on_in
        )
    };
    let shared = "R.1 AS RangeId,R.16 AS AnalysisId,toDateTime64(R.17,9,'UTC') AS RecordedAt,if(R.10='',P.RulesVersion,R.10) AS RulesVersion,R.2 AS ResourceId,R.3 AS ConnectionAlias,Ended AS JudgedReadUntil,Ended AS CollectedFrom,Ended AS CollectedUntil,if(R.11='',P.SchemaDigest,R.11) AS SchemaDigest,if(R.11='',P.ContractId,R.11) AS ContractId";
    let analysis = "R.6 AS CaseId,toFloat64(R.9) AS Score,Ended AS OriginalObservedUntil,R.13 AS InputReadComplete,R.14 AS RowOrdinal";
    let text = |seconds: &str| format!("formatDateTime(toDateTime64({seconds},9,'UTC'),'%Y-%m-%dT%H:%i:%SZ','UTC')");
    let own = [
        r#"R.1 AS PublicationId,R.4 AS JudgedSourceId,R.19 AS ConclusiveChecks,now64(9) AS ArrivedAt,replaceAll(P.Batches,'"rows":1,',concat('"rows":',toString(R.15),',')) AS Batches"#.to_owned(),
        format!(
            "{analysis},Ended AS OriginalObservedFrom,R.6 AS EpisodeId,R.7 AS Revision,concat(R.6,toString(R.7)) AS RevisionId,R.8 AS Lifecycle,nullIf(R.22,'') AS GoesOnIn,Ended AS OriginalRecordedAt,{} AS NativeFirstSeenAt,{} AS NativeLastSeenAt",
            text("R.20"),
            text("R.21")
        ),
        format!(
            "{analysis},Ended-INTERVAL 1 HOUR AS OriginalObservedFrom,concat(R.1,R.6) AS FindingId,R.18 AS CheckId,R.12 AS Severity,'needs-attention' AS Actionability,false AS Inactive"
        ),
    ];
    // The publication arrives last, as it does when the collector delivers.
    let holds: [fn(&Row) -> bool; 3] = [|row| row.place == 1, |row| row.has_incident, |row| row.has_finding];
    for ((table, own), holds) in TABLES.iter().zip(own).zip(holds).rev() {
        let rows = rows.iter().filter(|row| holds(row)).map(written).collect::<Vec<_>>().join(",");
        if rows.is_empty() {
            continue;
        }
        server.send(
            &format!(
                "INSERT INTO {table} WITH toDateTime64(R.5,9,'UTC') AS Ended SELECT P.* REPLACE({shared},{own}) FROM (SELECT * FROM {table} WHERE RangeId='{template}') AS P CROSS JOIN (SELECT arrayJoin([{rows}]) AS R) AS N"
            ),
            &[],
            60,
        );
    }
}

/// The copies of one published deadlock, as they arrive now.
fn deliver_deadlocks(server: &Server, template: &str, began: i64, rows: &[DeadlockRow]) {
    let rows = rows.iter().map(|row| {
        let at = began - i64::from(row.happened) * 60;
        let key = [&row.range_id, &row.resource_id, &row.source_id, &row.position].map(|part| format!("'{part}'"));
        format!("({},{at},{})", key.join(","), row.has_texts)
    });
    let rows = rows.collect::<Vec<_>>().join(",");
    let shared = format!(
        "R.1 AS RangeId,R.2 AS ResourceId,R.3 AS SourceId,R.6 AS ReferencesComplete,toDateTime64({began},9,'UTC') AS CollectedFrom,toDateTime64({began},9,'UTC') AS CollectedUntil"
    );
    for (table, own) in [
        ("CulpritDeadlocksV1", "R.4 AS RecordId,R.4 AS EventPosition,toDateTime64(R.5,9,'UTC') AS EventAt"),
        ("CulpritPublishedRangesV1", "R.1 AS PublicationId,now64(9) AS ArrivedAt"),
    ] {
        server.send(
            &format!(
                "INSERT INTO {table} SELECT P.* REPLACE({shared},{own}) FROM (SELECT * FROM {table} WHERE RangeId='{template}') AS P CROSS JOIN (SELECT arrayJoin([{rows}]) AS R) AS N"
            ),
            &[],
            60,
        );
    }
}

/// The deadlock that the cases copy, in the archive of the installed views.
async fn published_deadlock(server: &Server) -> String {
    let (source, row) = crate::capture_fixtures::deadlocks::deadlock("UPDATE dbo.Orders SET Qty = 1".into());
    let catalog = SchemaCatalog::new().unwrap();
    let recovery = Recovery::capture(server.client.destination(), catalog.digest(), source, vec![row], 2);
    let scenario = Scenario::new(server, recovery).await;
    scenario.complete().await;
    scenario.range.manifest().range_id.clone()
}

pub(super) async fn number(server: &Server, query: &str) -> i64 {
    server.values(format!("SELECT {query} AS N"), BTreeMap::new(), &[("N", "Int64")]).await[0][0].as_i64().unwrap()
}

/// Which incidents and deadlocks of the whole fleet are new in each step.
async fn assert_fleet_told(server: &Server, steps: &[i64; STEPS + 1]) {
    for (step, times) in steps.windows(2).enumerate() {
        let history = format!(
            "SELECT ConnectionAlias,toUInt64(Revision) AS Number,toUInt64(ConfiguredRules) AS Current FROM PilotNewIncidentWindow(from=fromUnixTimestamp64Nano({}),until=fromUnixTimestamp64Nano({}),asof=fromUnixTimestamp64Nano({}))",
            steps[0], steps[1], times[1],
        );
        let columns = [("ConnectionAlias", "String"), ("Number", "UInt64"), ("Current", "UInt64")];
        let rows = server.values(history, BTreeMap::new(), &columns).await;
        let heads = rows
            .iter()
            .map(|row| (row[0].as_str().unwrap().to_owned(), row[1].as_u64().unwrap(), row[2].as_u64().unwrap() == 1));
        assert_heads_at(step, &heads.collect::<Vec<_>>());
        let [from, until] = [times[0], times[1]].map(|at| format!("fromUnixTimestamp64Nano({at})"));
        let query = format!("SELECT EventPosition FROM PilotNewDeadlocks(from={from},until={until},asof={until})");
        let new = server.values(query, BTreeMap::new(), &[("EventPosition", "String")]).await;
        assert_new_deadlocks(step, new.iter().map(|row| row[0].as_str().unwrap().to_owned()).collect());
    }
}

/// Which incidents go on in another one, and at which connection that one is.
async fn assert_joined(server: &Server, began: i64) {
    let goes_on = format!(
        "SELECT ConnectionAlias,assumeNotNull(GoesOnAt) AS Other FROM PilotIncidentWindow(from=toDateTime64({began}-86400,9,'UTC'),until=now64(9),asof=now64(9)) WHERE isNotNull(GoesOnIn)"
    );
    let rows = server.values(goes_on, BTreeMap::new(), &[("ConnectionAlias", "String"), ("Other", "String")]).await;
    assert_goes_on(rows.iter().map(|row| [0, 1].map(|cell| row[cell].as_str().unwrap().to_owned()).into()).collect());
}

/// What each alert says about each database after each step.
async fn assert_databases_told(server: &Server, steps: &[i64; STEPS + 1]) {
    let asked = databases().into_iter().flat_map(|database| {
        let steps = steps.windows(2).enumerate();
        steps.flat_map(move |step| [(database, step, Alert::Incidents), (database, step, Alert::Findings)])
    });
    let answered = asked.map(async |(database, (step, times), alert)| {
        let view = match alert {
            Alert::Incidents => "NewIncidents",
            Alert::Findings => "NewHighFindings",
        };
        let [from, until] = [times[0], times[1]].map(|at| format!("fromUnixTimestamp64Nano({at})"));
        let query = format!(
            "SELECT CaseId,toUInt64(Cases) AS Cases FROM Pilot{view}(resource='{database}',from={from},until={until},asof={until}) ORDER BY Rank"
        );
        let told = server.values(query, BTreeMap::new(), &[("CaseId", "String"), ("Cases", "UInt64")]).await;
        let told = told.iter().map(|row| (row[0].as_str().unwrap().to_owned(), row[1].as_u64().unwrap()));
        assert_told(database, step, alert, &told.collect::<Vec<_>>());
    });
    join_all(answered).await;
}

/// The query of one of the alarms, and the limits that it sets for itself.
fn alarm(installed: &Installed, number: usize) -> (&str, &str) {
    let rule = &installed.assets.operator.alerts["groups"][number]["rules"][0]["data"][0]["model"]["rawSql"];
    rule.as_str().unwrap().rsplit_once(" SETTINGS ").unwrap()
}

/// Which incidents the alarm about missing data names, as their database and their episode.
fn named_as_held_back(server: &Server, installed: &Installed) -> Vec<(String, String)> {
    let (alarm, settings) = alarm(installed, 1);
    let query = format!(
        "SELECT ConnectionAlias,EpisodeId FROM ({alarm}) WHERE Kind='{HELD_BACK_INCIDENT}' AND Value>0 AND Incident!='' SETTINGS {settings}"
    );
    let named = server.asked_by_grafana(&query);
    named.iter().map(|row| [0, 1].map(|cell| row[cell].as_str().unwrap().to_owned()).into()).collect()
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn an_alert_tells_once_what_arrived_whenever_it_happened() {
    let server = Server::new();
    let installed = installed(&server).await;
    let deadlock = published_deadlock(&server).await;
    let began = number(&server, "toInt64(toUnixTimestamp(now()))").await;
    let now = "toInt64(toUnixTimestamp64Nano(now64(9)))";
    let mut steps = [number(&server, now).await; STEPS + 1];
    for step in 0..STEPS {
        deliver(&server, &installed.template, began, &arriving(step));
        deliver_deadlocks(&server, &deadlock, began, &deadlocks_arriving(step));
        steps[step + 1] = number(&server, now).await;
        let (database, episode) = held_back();
        let expected = if step == 0 { vec![(database.to_owned(), episode)] } else { vec![] };
        assert_eq!(named_as_held_back(&server, &installed), expected, "until its first record arrives");
    }

    let (incidents, settings) = alarm(&installed, 0);
    let named = format!(
        "SELECT ConnectionAlias,toBool(SeenFrom!='' AND ArrivedAt!='') AS BothTimes FROM ({incidents}) WHERE Kind='{NAMED_INCIDENT}' SETTINGS {settings}"
    );
    let named = server.asked_by_grafana(&named);
    let named = named.iter().map(|row| (row[0].as_str().unwrap().to_owned(), row[1].as_bool().unwrap()));
    assert_both_times(&named.collect::<Vec<_>>());

    let sums = format!(
        "SELECT Kind,toUInt64(count()) AS Alarms,toUInt64(sum(Value)) AS Incidents FROM ({incidents}) GROUP BY Kind ORDER BY Kind SETTINGS {settings}"
    );
    // The copied analysis has an incident too.
    let (named, others) = alarms(1);
    let expected =
        [[json!(NAMED_INCIDENT), json!(named), json!(named)], [json!(OTHER_INCIDENTS), json!(1), json!(others)]];
    assert_eq!(server.asked_by_grafana(&sums), expected);

    let (database, first_seen, last_seen) = OVER;
    let over = format!(
        "SELECT IsOpen,toInt64({began}-toUnixTimestamp(SeenFrom)) AS First,toInt64({began}-toUnixTimestamp(SeenUntil)) AS Last FROM PilotRecordedIncidentAlertsDuring(resource='{database}',window_from=fromUnixTimestamp64Nano({}),window_until=now64(9))",
        steps[0]
    );
    let columns = [("IsOpen", "Bool"), ("First", "Int64"), ("Last", "Int64")];
    let over = server.values(over, BTreeMap::new(), &columns).await;
    assert_eq!(over, [[json!(false), json!(first_seen * 60), json!(last_seen * 60)]], "it says that it's over");

    assert_fleet_told(&server, &steps).await;
    assert_joined(&server, began).await;
    assert_databases_told(&server, &steps).await;
    // The first arrival stays the first when the server merges the parts: every row keeps every value, also its arrival.
    let stored =
        || TABLES.map(|table| server.send(&format!("SELECT count(),sum(cityHash64(*)) FROM {table}"), &[], 30));
    let before = stored();
    for table in TABLES {
        server.execute(&format!("OPTIMIZE TABLE {table} FINAL"));
    }
    assert_eq!(stored(), before);
    assert_fleet_told(&server, &steps).await;
}
