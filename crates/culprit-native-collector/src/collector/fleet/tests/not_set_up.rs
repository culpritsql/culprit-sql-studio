//! A read that needs something that nobody has set up yet.
use super::{failing::serve, *};
use crate::collector::fleet::FleetRunner;
use culprit_model::error::SourceRefusal;
use culprit_protocol::{CollectionSelection, CollectionStop, FleetCollectionEvent};

/// Nothing has failed and nothing is lost. The read says when it's asked again, and then it asks for the time since. After a
/// failure it asks for the same time once more.
#[tokio::test(start_paused = true)]
async fn a_read_that_nobody_has_set_up_comes_again_now_and_then_with_a_window_that_grows() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.failure.lock().unwrap() = Some(CollectionStop::TimedOut);
    let words = culprit_model::catalog_key!("collection.read_refused.not_set_up");
    *backend.refusal.lock().unwrap() = Some(SourceRefusal::not_set_up("tools.read", words));
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let mut events = vec![];
    let keep = |event: &FleetCollectionEvent| {
        events.push(event.clone());
        Ok(())
    };
    serve(&mut runner, 60, keep).await.unwrap();

    assert!(events.iter().all(|event| event.next_allowed_seconds.is_some()), "{events:?}");
    let (failed, waiting) = events.split_first().unwrap();
    assert_eq!(failed.status, CollectionStatus::Incomplete(CollectionStop::TimedOut));
    assert!((3..=12).contains(&waiting.len()), "its schedule has one a minute: {waiting:?}");
    for event in waiting {
        assert_eq!((&event.status, &event.gap, event.error_code), (&CollectionStatus::Complete, &None, None));
        assert!(event.not_set_up().is_some(), "{event:?}");
    }
    let requests = backend.requests.lock().unwrap();
    let windows: Vec<_> = requests
        .iter()
        .map(|request| match &request.selection {
            CollectionSelection::ResourceHistory { from, until } => (from.clone(), until.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(windows[0], windows[1], "the time that the failed read asked for");
    assert!(windows[1..].windows(2).all(|pair| pair[0].1 < pair[1].1), "{windows:?}");
}
