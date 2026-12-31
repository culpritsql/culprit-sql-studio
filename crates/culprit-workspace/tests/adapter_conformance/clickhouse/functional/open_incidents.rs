//! The SQL half of the shared cases about open incidents.
use super::{
    arrivals::{deliver, number},
    source_rhythm::installed,
    *,
};
use crate::adapter_conformance::open_incidents::{
    Counts, IncidentView, assert_asked_for, assert_stand, at_the_server, published,
};

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn the_status_counts_what_goes_on_and_names_what_it_leaves_out() {
    let server = Server::new();
    let installed = installed(&server).await;
    let began = number(&server, "toInt64(toUnixTimestamp(now()))").await;
    deliver(&server, &installed.template, began, &published());
    let now = moment(&server).await;
    assert_all_counted(&server, began, &now).await;
    let heads = format!(
        "SELECT EpisodeId,Lifecycle FROM PilotHeads(episodes=(SELECT groupUniqArray(cityHash64(EpisodeId)) FROM CulpritIncidentsV1),since=toDateTime64(0,9,'UTC'),asof={now})"
    );
    let heads = server.values(heads, BTreeMap::new(), &[("EpisodeId", "String"), ("Lifecycle", "String")]).await;
    let heads = heads.iter().map(|row| [0, 1].map(|cell| row[cell].as_str().unwrap().to_owned()).into());
    assert_stand(&heads.collect::<Vec<_>>());
    server.send(
        &format!(
            "INSERT INTO CulpritIncidentsV1 SELECT P.* REPLACE(repeat('5',64) AS RangeId,'{}' AS EpisodeId,1 AS Revision,'active' AS Lifecycle,'instance' AS ResourceKind,'another server' AS ResourceId,repeat('5',64) AS DatabaseSelector,now64(9) AS RecordedAt,now64(9) AS CollectedUntil) FROM (SELECT * FROM CulpritIncidentsV1 WHERE RangeId='{}') AS P",
            at_the_server(),
            installed.template
        ),
        &[],
        60,
    );
    let store = culprit_store_clickhouse::evidence::ClickHouseReadStore::new(server.client.clone()).unwrap();
    assert_asked_for(&store, &installed.contract, &installed.database).await;
    // ClickHouse hands a list on from view to view only up to a size, and searches a long one row by row. An archive
    // with many incidents and a question about many analyses must get an answer all the same.
    fill(&server);
    let later = moment(&server).await;
    assert_all_counted(&server, began, &later).await;
    let query = format!(
        "SELECT count() AS Incidents FROM PilotNewIncidentWindow(from={now}-INTERVAL 1 DAY,until={later},asof={later})"
    );
    let counts = server.values(query, BTreeMap::new(), &[("Incidents", "UInt64")]).await;
    assert!(counts[0][0].as_u64().unwrap() > 0);
}

async fn moment(server: &Server) -> String {
    let now = number(server, "toInt64(toUnixTimestamp64Nano(now64(9)))").await;
    format!("fromUnixTimestamp64Nano({now})")
}

/// Many incidents whose analyses aren't published yet, and many published analyses without an incident.
fn fill(server: &Server) {
    let name = |of: &str| format!("lower(hex(SHA256(concat('{of}',toString(N.number)))))");
    for (table, own) in [
        ("CulpritIncidentsV1", format!("{} AS EpisodeId,{} AS RangeId", name("incident"), name("not published"))),
        (
            "CulpritPublishedRangesV1",
            format!(
                "{} AS RangeId,'large' AS ResourceId,'large' AS ConnectionAlias,now64(9) AS ArrivedAt",
                name("published")
            ),
        ),
    ] {
        server.send(
            &format!(
                "INSERT INTO {table} SELECT P.* REPLACE({own}) FROM (SELECT * FROM {table} ORDER BY CollectedUntil LIMIT 1) AS P CROSS JOIN numbers(20000) AS N"
            ),
            &[],
            60,
        );
    }
}

async fn assert_all_counted(server: &Server, began: i64, now: &str) {
    let oldest = format!("toInt64(ifNull(dateDiff('minute',OldestNewsAt,toDateTime64({began},9,'UTC')),-1)) AS Oldest");
    let as_of = format!("asof={now},max_age_seconds=1800");
    for view in [IncidentView::StatusRows, IncidentView::FleetSummary] {
        let mut columns = vec![
            ("Alias", "Nullable(String)"),
            ("Active", "UInt64"),
            ("Uncertain", "UInt64"),
            ("WithoutNews", "UInt64"),
            ("Oldest", "Int64"),
        ];
        let (call, reasons) = match view {
            IncidentView::StatusRows => {
                columns.extend([("NotShown", "UInt64"), ("First", "UInt64")]);
                (
                    format!("StatusRows({as_of})"),
                    ",toUInt64(UnselectedIncidentHeads) AS NotShown,toUInt64(UnavailableFirstObservations) AS First",
                )
            }
            IncidentView::FleetSummary => (format!("FleetSummary(from={now}-INTERVAL 1 DAY,until={now},{as_of})"), ""),
        };
        let query = format!(
            "SELECT Alias,toUInt64(ActiveIncidents) AS Active,toUInt64(UncertainIncidents) AS Uncertain,toUInt64(IncidentsWithoutNews) AS WithoutNews,{oldest}{reasons} FROM Pilot{call}"
        );
        let rows = server.values(query, BTreeMap::new(), &columns).await;
        let counted = rows.iter().map(|row| {
            let [active, uncertain, without_news] = [1, 2, 3].map(|cell| row[cell].as_u64().unwrap());
            let oldest_news = u32::try_from(row[4].as_i64().unwrap()).ok();
            let [not_shown, without_first_record] =
                [5_usize, 6].map(|cell| row.get(cell).map(|value| value.as_u64().unwrap()));
            let counts = Counts { active, uncertain, not_shown, without_first_record, without_news, oldest_news };
            (row[0].as_str().unwrap().to_owned(), counts)
        });
        view.assert_counted(&counted.collect::<Vec<_>>());
    }
}
