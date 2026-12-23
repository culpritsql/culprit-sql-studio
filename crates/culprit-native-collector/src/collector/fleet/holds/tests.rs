use super::*;
use crate::collector::fleet::{FleetJournal, FleetRunner, test_support::*};
use culprit_core::telemetry::{FleetInventory, ScheduledCollection, SnapshotDataset};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionStatus, FleetCollectionEvent};
use tokio_util::sync::CancellationToken;

/// "first" and "second" share a pool, and "other" is a server of its own.
fn servers(collection: ScheduledCollection) -> FleetInventory {
    let mut inventory = inventory(collection);
    let target = inventory.targets.remove(0);
    for (name, group) in [("first", "pool"), ("second", "pool"), ("other", "server")] {
        let mut target = target.clone();
        (target.id, target.connection, target.admission_group) = (name.into(), name.into(), group.into());
        inventory.targets.push(target);
    }
    inventory
}

#[tokio::test(start_paused = true)]
async fn a_read_that_may_still_run_holds_its_pool_and_no_other_server() {
    for collection in [
        ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings },
        // Here the discovery is lost, so the queue has no capture to remember it by.
        ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 },
    ] {
        let root = tempfile::tempdir().unwrap();
        let inventory = servers(collection);
        let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
        let mut outbox = outbox(&root.path().join("outbox")).await;
        let backend = Backend::new();
        *backend.loses.lock().unwrap() = Some("first".into());
        let of = |name: &str| backend.reads.lock().unwrap().iter().filter(|read| *read == name).count();
        let (stop, mut changes, mut waited) = (CancellationToken::new(), Vec::new(), Duration::ZERO);
        let report = |event: &FleetCollectionEvent| {
            if event.connection == "first" && of("first") == 1 {
                assert_eq!(event.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
            }
            if of("other") == 2
                && let Some(read) = backend.unsettled.lock().unwrap().first_mut()
            {
                // Somebody looks at the record while the runner checks it. That is no proof of an end.
                read.owned = true;
            }
            if of("other") == 3 && !backend.unsettled.lock().unwrap().is_empty() {
                let reads = backend.reads.lock().unwrap();
                let lost = reads.iter().position(|read| read == "first").unwrap();
                assert!(reads[lost + 1..].iter().all(|read| read == "other"), "the pool waits as a whole: {reads:?}");
                backend.unsettled.lock().unwrap().clear();
            }
            if of("first") > 1 && of("second") > 0 {
                stop.cancel();
            }
            Ok(())
        };
        let held = |notice: &SourceNotice| {
            let SourceNotice::Hold(hold) = notice else { panic!("every record can be read") };
            changes.push((hold.group.clone(), hold.connection.clone(), hold.state));
            waited = hold.held_for;
            Ok(())
        };
        let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
        let pool = |state| ("pool".to_owned(), "first".to_owned(), state);
        assert_eq!(changes.first(), Some(&pool(HoldState::Held { next_check: scheduler::RESOURCE_GAP })));
        assert_eq!(changes.last(), Some(&pool(HoldState::Released)));
        assert_eq!(changes.iter().filter(|change| change.2 == HoldState::Released).count(), 1);
        assert!(waited > Duration::ZERO, "the wait counts from its start, also without a recorded time");
    }
}

#[tokio::test(start_paused = true)]
async fn a_restart_holds_the_pool_again_before_its_first_read() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    backend.unsettled.lock().unwrap().push(UnsettledRead {
        connection: "second".into(),
        observation_id: "b".repeat(32),
        started_unix_seconds: Some(0),
        unreadable: None,
        owned: false,
    });
    let (stop, mut changes) = (CancellationToken::new(), Vec::new());
    let report = |_: &FleetCollectionEvent| {
        if backend.reads.lock().unwrap().len() == 3 {
            stop.cancel();
        }
        Ok(())
    };
    let held = |notice: &SourceNotice| {
        let SourceNotice::Hold(hold) = notice else { panic!("every record can be read") };
        changes.push((hold.connection.clone(), hold.held_for > Duration::from_secs(3600)));
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
    assert_eq!(*backend.reads.lock().unwrap(), ["other", "other", "other"]);
    assert_eq!(changes.first(), Some(&("second".to_owned(), true)));
}

/// The queue remembers a lost read and nothing says which group to hold. The run goes on, and nobody asks in a loop.
#[tokio::test(start_paused = true)]
async fn a_connection_that_the_queue_refuses_never_ends_the_run_and_waits_longer_each_time() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.refused.lock().unwrap() = Some("first".into());
    let (stop, mut refused, mut others) = (CancellationToken::new(), Vec::new(), 0);
    let report = |event: &FleetCollectionEvent| {
        if event.connection == "first" {
            assert_eq!(event.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
            refused.push(tokio::time::Instant::now());
        } else {
            assert_eq!(event.status, CollectionStatus::Complete);
            others += 1;
        }
        if refused.len() == 4 {
            stop.cancel();
        }
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&stop, None, |_| Ok(()), |_| panic!("there is nothing to hold"), report).await.unwrap();
    let minutes = refused.windows(2).map(|pair| (pair[1] - pair[0]).as_secs() / 60).collect::<Vec<_>>();
    // The pool of this connection adds its own distance to the first wait.
    assert!(minutes[0] >= 1 && minutes.is_sorted() && minutes[2] >= 4, "{minutes:?}");
    assert!(others > 4, "the databases that nobody refuses keep their pace");
}
