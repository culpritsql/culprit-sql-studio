use super::*;
use crate::collector::fleet::{FleetJournal, FleetRunner, test_support::*};
use culprit_core::telemetry::{FleetInventory, ScheduledCollection, SnapshotDataset};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionStatus, FleetCollectionEvent};
use tokio_util::sync::CancellationToken;

/// "first" and "second" share a pool, and "other" is a server of its own.
pub(super) fn servers(collection: ScheduledCollection) -> FleetInventory {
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
                // Its group waits until the read is settled, so there is no time to name.
                assert_eq!(event.next_allowed_seconds, None);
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
            let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
            let WaitReason::MayStillRun { answer, .. } = wait.reason;
            changes.push((wait.group.clone(), wait.connection.clone(), wait.next, answer));
            waited = wait.waited;
            Ok(())
        };
        let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
        let pool = |next| ("pool".to_owned(), "first".to_owned(), next, None);
        assert_eq!(changes.first(), Some(&pool(Some(scheduler::RESOURCE_GAP))));
        assert_eq!(changes.last().map(|change| change.2), Some(None));
        assert_eq!(changes.iter().filter(|change| change.2.is_none()).count(), 1);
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
        let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
        changes.push((wait.connection.clone(), wait.waited > Duration::from_secs(3600)));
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
            assert_eq!(event.next_allowed_seconds, None);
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

#[tokio::test(start_paused = true)]
async fn a_server_is_asked_ever_less_often_until_it_confirms_the_end() {
    use culprit_protocol::lost_read::{EndUnknown, ReadEnd};
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.loses.lock().unwrap() = Some("first".into());
    let unknown = ReadEnd::Unknown(EndUnknown::NoAnswer);
    *backend.answers.lock().unwrap() =
        [unknown, ReadEnd::Running, unknown, unknown, unknown, unknown, ReadEnd::Ended].into();
    let (stop, mut answers, started) = (CancellationToken::new(), Vec::new(), tokio::time::Instant::now());
    let pool = std::sync::Mutex::new(Vec::new());
    let report = |event: &FleetCollectionEvent| {
        let mut pool = pool.lock().unwrap();
        if event.connection != "other" {
            pool.push(tokio::time::Instant::now());
        }
        if pool.len() == 4 {
            stop.cancel();
        }
        Ok(())
    };
    let held = |notice: &SourceNotice| {
        let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
        let WaitReason::MayStillRun { answer, .. } = wait.reason;
        if wait.next.is_some() && answers.last() != Some(&answer) {
            answers.push(answer);
        }
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
    assert_eq!(answers, [None, Some(unknown), Some(ReadEnd::Running), Some(unknown)]);

    let questions = backend.questions.lock().unwrap();
    let minutes = |from: tokio::time::Instant, to: tokio::time::Instant| (to - from).as_secs() / 60;
    let gaps = questions.windows(2).map(|pair| minutes(pair[0], pair[1])).collect::<Vec<_>>();
    assert_eq!(gaps, [2, 4, 8, 15, 15, 15]);
    assert!(minutes(started, questions[0]) >= 1);
    // The pool goes on one read at a time, although all of its work is long due.
    let pool = pool.lock().unwrap();
    assert!(pool[1] >= *questions.last().unwrap());
    assert!(pool[1..].windows(2).all(|pair| pair[1] - pair[0] >= Duration::from_secs(1)), "{pool:?}");
}

/// Without a record nobody knows what to ask for. Once it is back, the server is asked at the next check.
#[tokio::test(start_paused = true)]
async fn a_server_is_asked_only_about_a_read_that_is_recorded() {
    use culprit_protocol::lost_read::{EndUnknown, ReadEnd};
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.unsettled.lock().unwrap() = vec![crate::collector::fleet::UnsettledRead {
        connection: "first".into(),
        observation_id: "a".repeat(32),
        started_unix_seconds: None,
        owned: false,
        unreadable: Some("state.json".into()),
    }];
    *backend.answers.lock().unwrap() = [ReadEnd::Ended].into();
    let (stop, mut others) = (CancellationToken::new(), 0);
    let report = |event: &FleetCollectionEvent| {
        if event.connection != "other" {
            stop.cancel();
            return Ok(());
        }
        others += 1;
        if others == 5 {
            assert!(backend.questions.lock().unwrap().is_empty());
            backend.unsettled.lock().unwrap()[0].unreadable = None;
        }
        Ok(())
    };
    let held = |notice: &SourceNotice| {
        let SourceNotice::Wait(wait) = notice else { panic!("the queue explains the file") };
        if wait.next.is_some() {
            let WaitReason::MayStillRun { answer, unreadable, .. } = &wait.reason;
            assert_eq!(*answer, Some(ReadEnd::Unknown(EndUnknown::Unrecorded)));
            assert_eq!((wait.next, wait.needs_operator()), (Some(scheduler::RESOURCE_GAP), unreadable.is_some()));
        }
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
    assert_eq!(backend.questions.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_run_with_a_fixed_amount_of_work_does_not_wait_for_long_when_only_held_servers_are_left() {
    use culprit_protocol::lost_read::EndUnknown::{NoAnswer, Unsupported};
    let running = [ReadEnd::Running; 3];
    let late = [ReadEnd::Running, ReadEnd::Unknown(NoAnswer), ReadEnd::Ended];
    for (answers, questions, minutes, ends) in [
        (&running[..], 3, 7..9, false),
        (&late, 3, 7..9, true),
        // Asking again can't change this answer.
        (&[ReadEnd::Unknown(Unsupported)], 1, 1..2, false),
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
        inventory.targets.truncate(2);
        let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
        let mut outbox = outbox(&root.path().join("outbox")).await;
        let backend = Backend::new();
        *backend.loses.lock().unwrap() = Some("first".into());
        *backend.answers.lock().unwrap() = answers.iter().copied().collect();
        let (started, lost) = (tokio::time::Instant::now(), std::sync::OnceLock::new());
        let report = |event: &FleetCollectionEvent| {
            if event.connection == "first" {
                _ = lost.set(tokio::time::Instant::now());
            }
            Ok(())
        };
        let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        let result = runner.run(&CancellationToken::new(), Some(3), report).await;
        assert_eq!(backend.questions.lock().unwrap().len(), questions);
        let lost = *lost.get().unwrap_or(&started);
        let last = *backend.questions.lock().unwrap().last().unwrap();
        assert!(minutes.contains(&((last - lost).as_secs() / 60)), "{:?}", last - lost);
        if ends {
            assert_eq!(result.unwrap().attempts, 3);
            continue;
        }
        let error = result.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        let command = format!("culprit collect admission acknowledge {}", "a".repeat(32));
        assert!(error.message.contains("pool") && error.message.contains(&command), "{}", error.message);
        assert_eq!(backend.reads.lock().unwrap().last().unwrap(), "first");
    }
}

#[tokio::test(start_paused = true)]
async fn a_run_with_a_fixed_amount_of_work_goes_on_with_the_other_servers_and_then_reports_the_held_one() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    *backend.loses.lock().unwrap() = Some("first".into());
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let error = runner.run(&CancellationToken::new(), Some(20), |_| Ok(())).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    let reads = backend.reads.lock().unwrap();
    let lost = reads.iter().position(|read| read == "first").unwrap();
    assert!(reads.len() == 20 && reads[lost + 1..].iter().all(|read| read == "other"), "{reads:?}");
}
