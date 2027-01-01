//! The list of running requests on a real server.
use super::*;
use culprit_protocol::activity::ActivityFocusSource;

/// The script runs a long request, and beside it 20 short ones all the time.
#[tokio::test]
#[ignore = "dev/smoke-clickhouse-source.py supplies a disposable HTTP endpoint"]
async fn a_poll_has_a_long_request_beside_those_that_have_just_begun() {
    let provider = open(&disposable_server()).unwrap();
    let selection = CollectionSelection::plain_activity();
    let budget = recipes::telemetry_recipes().into_iter().find(|recipe| recipe.id.as_str() == "clickhouse.activity");
    let request = CollectionRequest { subject: CollectionSubject::Database, selection, budget: budget.unwrap().budget };
    let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap()
    else {
        panic!("a poll has one page")
    };
    let is_the_long_one = |record: &TelemetryRecord| match record {
        TelemetryRecord::Activity(row) => row.key.request.as_ref().is_some_and(|request| request.id == "smoke-running"),
        _ => false,
    };
    assert!(records.iter().any(is_the_long_one), "{records:?}");
    let poll = description.activity_snapshot().unwrap();
    assert!(poll.can_show_absence(), "{poll:?}");
    source.finish().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
