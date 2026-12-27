//! The SQL half of the shared cases about open incidents.
use super::{
    arrivals::{deliver, number},
    source_rhythm::installed,
    *,
};
use crate::adapter_conformance::open_incidents::{Counts, assert_counted, assert_stand, published};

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
    // ClickHouse hands a list on from view to view only up to a size, and searches a long one row by row. An archive
    // with many incidents and a question about many analyses must get an answer all the same.
    fill(&server);
    let later = moment(&server).await;
    assert_all_counted(&server, began, &later).await;
    let new = format!(
        "toInt64((SELECT count() FROM PilotNewIncidentWindow(from={now}-INTERVAL 1 DAY,until={later},asof={later})))"
    );
    assert!(number(&server, &new).await > 0);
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
    let of_the_status = "toUInt64(UnselectedIncidentHeads) AS NotShown,toUInt64(UnavailableFirstObservations) AS First";
    for (view, arguments) in
        [("StatusRows", String::new()), ("FleetSummary", format!("from={now}-INTERVAL 1 DAY,until={now},"))]
    {
        // The fleet doesn't say why an incident isn't shown. The status does.
        let own = if view == "StatusRows" { of_the_status } else { "toUInt64(0) AS NotShown,toUInt64(0) AS First" };
        let query = format!(
            "SELECT Alias,toUInt64(ActiveIncidents) AS Active,toUInt64(UncertainIncidents) AS Uncertain,{own},toUInt64(IncidentsWithoutNews) AS WithoutNews,{oldest} FROM Pilot{view}({arguments}asof={now},max_age_seconds=1800)"
        );
        let numbers = ["Active", "Uncertain", "NotShown", "First", "WithoutNews"].map(|name| (name, "UInt64"));
        let columns = [&[("Alias", "Nullable(String)")][..], &numbers, &[("Oldest", "Int64")]].concat();
        let rows = server.values(query, BTreeMap::new(), &columns).await;
        let counted = rows.iter().map(|row| {
            let [active, uncertain, not_shown, without_first_record, without_news] =
                [1, 2, 3, 4, 5].map(|cell| row[cell].as_u64().unwrap());
            let oldest_news = u32::try_from(row[6].as_i64().unwrap()).ok();
            let counts = Counts { active, uncertain, not_shown, without_first_record, without_news, oldest_news };
            (row[0].as_str().unwrap().to_owned(), counts)
        });
        assert_counted(view, &counted.collect::<Vec<_>>());
    }
}
