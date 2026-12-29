//! The SQL half of the shared cases about several analyses of the same read or of the same cause.
use super::{
    arrivals::{deliver, number},
    source_rhythm::installed,
    *,
};
use crate::adapter_conformance::several_analyses::{assert_counting, assert_listed, databases, published};
use futures_util::future::join_all;

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn every_list_leaves_out_what_another_analysis_of_the_read_overrules() {
    let server = Server::new();
    let installed = installed(&server).await;
    let began = number(&server, "toInt64(toUnixTimestamp(now()))").await;
    deliver(&server, &installed.template, began, &published());
    let now = number(&server, "toInt64(toUnixTimestamp64Nano(now64(9)))").await;
    let now = format!("fromUnixTimestamp64Nano({now})");
    let text = |cell: &Value| cell.as_str().unwrap().to_owned();
    let answered = databases().into_iter().map(async |database| {
        let answers = format!(
            "SELECT CaseId,AnalysisId,toUInt64(Readings) AS Readings FROM PilotAnswersAt(resource='{database}',window_from={now}-INTERVAL 1 DAY,window_until={now},asof={now}) ORDER BY Rank"
        );
        let columns = [("CaseId", "String"), ("AnalysisId", "String"), ("Readings", "UInt64")];
        let answers = server.values(answers, BTreeMap::new(), &columns).await;
        let answers = answers.iter().map(|row| (text(&row[0]), text(&row[1]), row[2].as_u64().unwrap()));
        assert_counting(database, &answers.collect::<Vec<_>>());
        for list in ["Findings", "NewHighFindings"] {
            let listed = format!(
                "SELECT CaseId FROM Pilot{list}(resource='{database}',from={now}-INTERVAL 1 DAY,until={now},asof={now})"
            );
            let listed = server.values(listed, BTreeMap::new(), &[("CaseId", "String")]).await;
            assert_listed(database, list, listed.iter().map(|row| text(&row[0])).collect());
        }
    });
    join_all(answered).await;
}
