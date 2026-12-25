//! A capture of the plan cache goes from list to list, and ends with what it has.
use super::*;
use crate::telemetry::streamed::cache_script as rows;
use culprit_mssql_knowledge::{
    plan_cache::reads::{
        cached_definitions::{fixture, listed::STATEMENTS_PER_LIST},
        capture::{CacheCapture, cached_definitions::CachedDefinitions},
    },
    plan_capture::cache::{CacheRead, CacheRow},
};
use culprit_protocol::SnapshotScope;

const STATEMENTS: usize = 20;

fn busy() -> Rec {
    replace(&pressure(), &[("avg_data_io_percent", Val::Float(99.0))])
}

/// The load is checked before the ranking and before each of the two lists.
fn capture(loads: [Rec; 2]) -> StreamReader<StreamingRead, CacheCapture<CachedDefinitions>> {
    let row = rows::frame(CacheRead::Definitions, Some(true));
    let ranked = |at: usize| {
        let statement = replace(&row, &[("plan_handle", Val::Text(format!("0x{:04x}", at + 1)))]);
        fixture::ranked(&statement, STATEMENTS as i64)
    };
    let [first, second] = loads;
    let native = FakeRead::new(vec![
        Ok(vec![rows::grant_platform()]),
        Ok(vec![rows::grant_authority("2020-01-01T06:02:00Z")]),
        Ok(vec![pressure()]),
        Ok((0..STATEMENTS).map(ranked).collect()),
        Ok(vec![first]),
        Ok(vec![second]),
        Ok(vec![rows::grant_authority("2020-01-01T06:02:01Z")]),
    ]);
    let batches = [STATEMENTS_PER_LIST, STATEMENTS - STATEMENTS_PER_LIST]
        .map(|statements| Ok(ReadBatch { rows: vec![row.clone(); statements], complete: true }));
    let io = StreamingRead { native, batches: batches.into(), starts: 0, pause_batches: false };
    let budget = CollectionBudget::default();
    StreamReader::bind(io, CacheCapture::new(CachedDefinitions, budget, None, "fixture.invalid".into(), 1433))
}

#[tokio::test]
async fn a_list_follows_the_one_before_until_the_server_comes_under_load() {
    for (load, lists, rows, expected) in [(pressure(), 2, STATEMENTS, None), (busy(), 1, 16, Some((16, 20)))] {
        let mut source = capture([pressure(), load]);
        source.describe().await.unwrap();
        source.begin().await.unwrap();
        let mut read = 0;
        loop {
            let batch = source.next_batch().await.unwrap();
            assert!(batch.rows.iter().all(|row| matches!(row, CacheRow::Definition(_))));
            read += batch.rows.len();
            if batch.complete {
                break;
            }
        }
        assert_eq!((read, source.io.starts), (rows, lists));
        let recheck = source.recheck().await.unwrap();
        let [SnapshotScope::Available { part, .. }] = recheck.scopes.as_slice() else { panic!("one readable source") };
        let part = part.as_ref().map(|part| match part {
            culprit_model::coverage::SourcePart::Costliest(part) => (part.read, part.of),
            culprit_model::coverage::SourcePart::Catalog(_) => panic!("the cache isn't a catalog"),
        });
        assert_eq!(part, expected);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_capture_that_has_nothing_yet_is_refused_under_load() {
    let mut source = capture([busy(), pressure()]);
    source.describe().await.unwrap();
    let refused = source.begin().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::Pressure);
    assert_eq!(source.io.starts, 0);
}
