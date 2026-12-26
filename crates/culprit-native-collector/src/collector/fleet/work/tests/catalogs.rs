use super::*;
use crate::collector::fleet::test_support::*;
use culprit_model::coverage::{CatalogPart, ListedTables, SourcePart, StateSourceCoverage};

#[tokio::test]
async fn a_large_catalog_goes_on_after_each_part_and_starts_again_behind_its_end_or_two_failures() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Columns });
    let job = job(&inventory);
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let source = Backend::new();
    // Answers with this part, after a restart, and returns where the request wanted to go on.
    let mut run = async |after: Option<[i32; 2]>, through: Option<[i32; 2]>, stop: Option<CollectionStop>| {
        let ids = |ids: Option<[i32; 2]>| ids.map(Vec::from);
        let part = CatalogPart { after: ids(after), through: ids(through) };
        let coverage = StateSourceCoverage::collected("fixture".into(), 0);
        *source.state_sources.lock().unwrap() =
            Some(vec![coverage.with_part((after.is_some() || through.is_some()).then_some(SourcePart::Catalog(part)))]);
        *source.status.lock().unwrap() = stop.map_or(CollectionStatus::Complete, CollectionStatus::Incomplete);
        let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
        let mut storage = CaptureStorage::local(&mut outbox);
        let cancellation = CancellationToken::new();
        let result = execute(&admitted(&source), &journal, &mut storage, &job, &cancellation, now()).await.unwrap();
        assert_eq!(matches!(result.outcome, Outcome::Complete), stop.is_none(), "{after:?} {through:?} {stop:?}");
        source.requests.lock().unwrap().last().unwrap().selection.catalog_position().cloned()
    };
    let (first, second) = ([7, 2], [9, 1]);
    assert_eq!(run(None, Some(first), None).await, None);
    assert_eq!(run(Some(first), Some(second), None).await, Some(first.into()));
    // Pressure says nothing about the rows, so it doesn't count.
    for stop in [CollectionStop::TimedOut, CollectionStop::Pressure, CollectionStop::TimedOut] {
        assert_eq!(run(Some(second), None, Some(stop)).await, Some(second.into()));
    }
    assert_eq!(run(None, Some(first), None).await, None);
    assert_eq!(run(Some(first), None, None).await, Some(first.into()));
    assert_eq!(run(None, None, None).await, None);
}

#[tokio::test]
async fn a_list_that_took_all_of_its_time_is_read_a_day_later_and_its_event_says_how_far_it_came() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Tables });
    let job = job(&inventory);
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let source = Backend::new();
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut run = async |part| {
        let list = StateSourceCoverage::collected("fixture".into(), 0).with_part(Some(SourcePart::Tables(part)));
        *source.state_sources.lock().unwrap() = Some(vec![list.clone()]);
        let (admitted, cancellation) = (admitted(&source), CancellationToken::new());
        let mut storage = CaptureStorage::local(&mut outbox);
        (list, execute(&admitted, &journal, &mut storage, &job, &cancellation, now()).await.unwrap())
    };
    let first = ListedTables::First { read: 500, of: 1_200, stopped: CollectionStop::TimedOut };
    let (list, result) = run(first).await;
    assert!(matches!(result.outcome, Outcome::LargeList));
    assert_eq!(result.event.cut_lists, [list]);
    for whole_or_wrong in [
        ListedTables::Without { gone: vec!["_orders_new".into()] },
        ListedTables::Changed { changed: 13, of: 1_200, allowed: 12 },
    ] {
        let (_, result) = run(whole_or_wrong).await;
        assert!(matches!(result.outcome, Outcome::Complete), "the next one can be better in a few hours");
        assert!(result.event.cut_lists.is_empty(), "no limit ended it");
    }
}
