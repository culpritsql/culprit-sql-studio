//! The list of running requests on a real server.
use super::*;
use culprit_protocol::activity::ActivityFocusSource;

/// The script runs two long requests of one user, and beside them 20 short ones all the time.
#[tokio::test]
#[ignore = "dev/smoke-clickhouse-source.py supplies a disposable HTTP endpoint"]
async fn a_poll_has_each_long_request_beside_those_that_have_just_begun() {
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
    for long in ["smoke-running", "smoke-running-too"] {
        let found = records.iter().find_map(|record| match record {
            TelemetryRecord::Activity(row) if row.key.session.id == long => Some(row),
            _ => None,
        });
        let row = found.unwrap_or_else(|| panic!("{long} is missing: {records:?}"));
        let user = row.client.as_ref().and_then(|client| client.user.as_ref());
        assert!(row.key.is_a_query() && user.is_some() && row.statement.whole_text().is_some(), "{row:?}");
    }
    let poll = description.activity_snapshot().unwrap();
    assert!(poll.can_show_absence(), "{poll:?}");
    source.finish().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
