//! More requests have or await query memory than one read describes. Both questions about it still get their answer.
use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_model::coverage::{CostliestPart, SourceState};
use culprit_mssql::request_work::memory::{capture::fixture::listed, choice::left_out};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

const DESCRIBED: usize = 200;

fn native_row_of(session: i64) -> NativeRow {
    let session = [("session_id", Val::Int(session)), ("grant_session_id", Val::Int(session))];
    replace(&focused::waiting_grant_row(), &session)
}

/// Request 42 comes last in the list, behind `others` further ones. The server ends the list at 5,001 rows.
fn replies(own: &NativeRow, others: usize) -> Replies {
    let ids = || 1000..1000 + others as i64;
    let list = ids().map(|id| listed(id, (id == 1150).then_some(1 << 20), id == 1140)).chain([listed(42, None, false)]);
    let found = ids().take(DESCRIBED - 1).map(native_row_of).chain([own.clone()]);
    let mut replies = grant_replies(ids().take(DESCRIBED + 1).map(native_row_of).collect(), true);
    replies.splice(4..4, [Ok(list.take(5_001).collect()), Ok(found.collect())]);
    replies
}

async fn waiting() -> (NativeRow, CollectionRequest) {
    let own = native_row_of(42);
    let (_, focus) = activity_focus(own.clone(), "crowded-execution-grants", b"crowded execution grants").await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
            Box::new(focus),
        ),
        budget: culprit_mssql_host::native::capture_budgets::bounded(
            "mssql.focused-request-memory",
            &CollectionBudget::default(),
        ),
    };
    (own, request)
}

#[tokio::test]
async fn both_memory_questions_are_answered_with_300_and_with_more_than_5_000_requests_and_say_how_many() {
    let questions = [waiting().await, (output::output_row(), output::output_request().await)];
    for (own, request) in questions {
        for (others, words) in [
            (299, "300 requests had query memory or waited for it, so Culprit describes only 200 of them."),
            (
                5_100,
                "At least 5,001 requests had query memory or waited for it, so Culprit describes only 200 of them.",
            ),
        ] {
            let (mut source, trace) = source(replies(&own, others), &request, None);
            let description = source.describe().await.unwrap();
            assert!(description.matches_request(&request).is_ok(), "{words}");
            let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 8, "the list and those who were chosen, and nothing else");
            assert_eq!(source.close().await, SourceShutdown::Quiescent);

            let snapshot = description.observation.snapshot().unwrap();
            assert_eq!((snapshot.records as usize, records.len()), (DESCRIBED, DESCRIBED));
            let coverage = &snapshot.sources[0];
            assert!(coverage.is_valid());
            assert_eq!(coverage.state, SourceState::Partial);
            let of = if others == 299 { 300 } else { 5_001 };
            assert_eq!(coverage.costliest, Some(CostliestPart { read: 200, of }));
            assert!(left_out(coverage).unwrap().render().starts_with(words));
            let asked = &trace.calls()[5];
            assert!(
                asked
                    .sql
                    .contains("CONCAT(',',mg.session_id,':',mg.request_id,',') COLLATE Latin1_General_100_BIN2,@P2)>0")
            );
        }
    }
}

#[tokio::test]
async fn two_hundred_requests_need_no_further_query() {
    let (own, request) = waiting().await;
    let rows = (1000..1199).map(native_row_of).chain([own]).collect::<Vec<_>>();
    assert_eq!(rows.len(), DESCRIBED);
    let (mut source, _) = source(grant_replies(rows, true), &request, None);
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.snapshot().unwrap().sources[0].costliest, None);
    assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), DESCRIBED);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
