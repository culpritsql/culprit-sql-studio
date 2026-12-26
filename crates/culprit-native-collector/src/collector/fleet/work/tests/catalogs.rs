use super::*;
use crate::collector::fleet::test_support::*;
use culprit_model::coverage::{ListedTables, SourcePart, StateSourceCoverage};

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
