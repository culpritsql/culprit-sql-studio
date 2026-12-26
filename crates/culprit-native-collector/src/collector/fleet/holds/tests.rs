use super::*;
use crate::collector::fleet::{FleetJournal, FleetRunner, test_support::*};
use culprit_core::telemetry::{ScheduledCollection, SnapshotDataset};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionStatus, FleetCollectionEvent};
use tokio_util::sync::CancellationToken;

/// "first" and "second" share a pool, and "other" is a server of its own.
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
            let WaitReason::MayStillRun { answer, .. } = wait.reason else { panic!("nothing was tried") };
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
        sessions: RecordedSessions::default(),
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

/// Somebody took a dead database out of the list, and nobody knows whether its last read still runs.
#[tokio::test(start_paused = true)]
async fn a_database_that_left_holds_its_pool_until_its_last_read_has_ended() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let mut inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    drop(FleetJournal::open(&state, &inventory, "one").await.unwrap());
    inventory.targets.retain(|target| target.id != "first");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    backend.unsettled.lock().unwrap().push(UnsettledRead {
        connection: "first".into(),
        observation_id: "a".repeat(32),
        started_unix_seconds: Some(0),
        unreadable: None,
        // Somebody looks at the record while the collector starts.
        owned: true,
        sessions: RecordedSessions::default(),
    });
    let (stop, mut changes) = (CancellationToken::new(), Vec::new());
    let report = |_: &FleetCollectionEvent| {
        let reads = backend.reads.lock().unwrap();
        if reads.iter().filter(|read| *read == "other").count() == 3 {
            let mut unsettled = backend.unsettled.lock().unwrap();
            assert!(unsettled.is_empty() || reads.iter().all(|read| read == "other"), "the pool waits: {reads:?}");
            unsettled.clear();
        }
        if reads.iter().any(|read| read == "second") {
            stop.cancel();
        }
        Ok(())
    };
    let held = |notice: &SourceNotice| {
        let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
        changes.push((wait.group.clone(), wait.connection.clone(), wait.next.is_some()));
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
    let pool = |waits| ("pool".to_owned(), "first".to_owned(), waits);
    assert_eq!((changes.first(), changes.last()), (Some(&pool(true)), Some(&pool(false))));
    assert!(journal.left_connections().await.unwrap().is_empty(), "nobody waits for it any more");
}

/// Then nobody waits for its last read. It stays known in case another database of the pool joins before that has ended.
#[tokio::test(start_paused = true)]
async fn the_last_database_of_a_pool_leaves_without_a_hold() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let mut inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    drop(FleetJournal::open(&state, &inventory, "one").await.unwrap());
    inventory.targets.retain(|target| target.id == "other");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    backend.unsettled.lock().unwrap().push(UnsettledRead {
        connection: "first".into(),
        observation_id: "a".repeat(32),
        started_unix_seconds: Some(0),
        unreadable: None,
        owned: false,
        sessions: RecordedSessions::default(),
    });
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let nothing = |_: &SourceNotice| panic!("nobody shares anything with it");
    let ran = runner.run_reporting(&CancellationToken::new(), Some(1), |_| Ok(()), nothing, |_| Ok(())).await.unwrap();
    assert_eq!(ran.complete, 1);
    let left = journal.left_connections().await.unwrap();
    assert_eq!(left, BTreeMap::from([("first".into(), "pool".into())]), "nothing of the second one runs");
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
        let WaitReason::MayStillRun { answer, .. } = wait.reason else { panic!("nothing was tried") };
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
        sessions: RecordedSessions::unnamed(),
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
            let WaitReason::MayStillRun { answer, unreadable, .. } = &wait.reason else { panic!("nothing was tried") };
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

/// One session whose server ends every statement after `seconds`.
pub(super) fn limited(seconds: u64) -> RecordedSessions {
    sending(seconds, 0)
}

/// One session whose server ends every statement after `seconds`, but goes on sending for up to `more` seconds.
pub(super) fn sending(seconds: u64, more: u64) -> RecordedSessions {
    use culprit_protocol::lost_read::{EndsAtLimit, RecordedSession, StatementLimit};
    let (statement_ms, sending_ms) = (seconds * 1_000, more * 1_000);
    let limit = StatementLimit { session: 7, ends: EndsAtLimit::All, statement_ms, sending_ms };
    let session = RecordedSession::new("7".into()).unwrap().with_limit(Some(limit));
    RecordedSessions { known: vec![session], ..Default::default() }
}

struct Lost {
    root: tempfile::TempDir,
    inventory: culprit_core::telemetry::FleetInventory,
    backend: Backend,
}

/// What the run said about the pool, with the minutes since the first read of it was lost.
#[derive(Debug, PartialEq)]
enum Said {
    /// The time until the hold ends by itself.
    Held(Option<u64>),
    EndedByTime,
    EndedByAnswer,
    Paused(u64),
    TriedAgain,
}

impl Lost {
    fn new(sessions: RecordedSessions) -> Self {
        let backend = Backend::new();
        *backend.loses.lock().unwrap() = Some("first".into());
        *backend.sessions.lock().unwrap() = sessions;
        let mut inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
        inventory.targets.retain(|target| target.connection != "second");
        Self { root: tempfile::tempdir().unwrap(), inventory, backend }
    }

    /// Runs for so many minutes. `read` hears of each read of the pool.
    async fn run(&self, minutes: u64, read: impl Fn(usize)) -> (Vec<(u64, Said)>, Vec<u64>) {
        let journal = FleetJournal::open(&self.root.path().join("state"), &self.inventory, "one").await.unwrap();
        let mut outbox = outbox(&self.root.path().join("outbox")).await;
        let (stop, started) = (CancellationToken::new(), tokio::time::Instant::now());
        let minute = || (started.elapsed().as_secs() + 30) / 60;
        let (mut said, mut reads) = (Vec::new(), Vec::new());
        let report = |event: &FleetCollectionEvent| {
            if event.connection != "other" {
                reads.push(minute());
                read(reads.len());
            }
            if minute() >= minutes {
                stop.cancel();
            }
            Ok(())
        };
        let held = |notice: &SourceNotice| {
            let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
            let rest = |time: Duration| (time.as_secs() + 30) / 60;
            said.push((
                minute(),
                match (&wait.reason, wait.next) {
                    (WaitReason::MayStillRun { .. }, Some(_)) => Said::Held(wait.resumes.map(rest)),
                    (WaitReason::MayStillRun { .. }, None) if wait.resumes.is_some() => Said::EndedByTime,
                    (WaitReason::MayStillRun { .. }, None) => Said::EndedByAnswer,
                    (WaitReason::IncompleteReads, Some(next)) => Said::Paused(rest(next)),
                    (WaitReason::IncompleteReads, None) => Said::TriedAgain,
                },
            ));
            Ok(())
        };
        let mut runner = FleetRunner::new(&self.backend, &self.inventory, "one", &journal, &mut outbox).unwrap();
        runner.run_reporting(&stop, None, |_| Ok(()), held, report).await.unwrap();
        (said, reads)
    }
}

/// The end of each hold, in minutes since the start of the run.
fn ends(said: &[(u64, Said)]) -> Vec<u64> {
    said.iter().filter(|(_, said)| *said == Said::EndedByTime).map(|(minute, _)| *minute).collect()
}

#[tokio::test(start_paused = true)]
async fn a_hold_ends_by_time_only_if_the_server_confirmed_a_limit() {
    // Three times the limit, and at least five minutes.
    for (seconds, minutes) in [(20, 5), (200, 10)] {
        let lost = Lost::new(limited(seconds));
        let (said, reads) = lost.run(30, |_| ()).await;
        assert_eq!(said[0].1, Said::Held(Some(minutes)));
        assert_eq!(ends(&said), [said[0].0 + minutes], "{said:?}");
        assert!(reads.iter().all(|read| *read <= said[0].0 || *read >= said[0].0 + minutes), "{reads:?}");
        assert!(reads.len() > 3, "the pool goes on after a complete read: {reads:?}");
        assert_eq!(*lost.backend.ended.lock().unwrap(), [limited(seconds)]);
    }
    for unclear in [RecordedSessions::unnamed(), RecordedSessions { opening: 1, ..limited(20) }] {
        let lost = Lost::new(unclear);
        let (said, reads) = lost.run(120, |_| ()).await;
        assert!(said.iter().all(|(_, said)| *said == Said::Held(None)), "{said:?}");
        assert_eq!(reads.len(), 1);
        assert!(lost.backend.ended.lock().unwrap().is_empty());
    }
}

/// The wait counts from the start of this run, however long ago the read was lost.
#[tokio::test(start_paused = true)]
async fn after_a_restart_the_wait_begins_again() {
    let lost = Lost::new(limited(20));
    *lost.backend.loses.lock().unwrap() = None;
    lost.backend.unsettled.lock().unwrap().push(UnsettledRead {
        connection: "first".into(),
        observation_id: "b".repeat(32),
        started_unix_seconds: Some(0),
        unreadable: None,
        owned: false,
        sessions: limited(20),
    });
    let (said, reads) = lost.run(20, |_| ()).await;
    assert_eq!((&said[0], ends(&said)), (&(0, Said::Held(Some(5))), vec![5]));
    assert!(reads[0] >= 5);
}

#[tokio::test(start_paused = true)]
async fn a_server_that_says_that_the_read_still_runs_is_right_whatever_its_limit_is() {
    // It is asked after one minute, three and seven.
    let unknown = ReadEnd::Unknown(EndUnknown::NoAnswer);
    for (answers, end) in [
        (vec![unknown, ReadEnd::Running, unknown], Some(7)),
        // It runs longer than its limit allows, so from here on only an answer counts.
        (vec![unknown, ReadEnd::Running, ReadEnd::Running, unknown], None),
    ] {
        let lost = Lost::new(limited(20));
        lost.backend.answers.lock().unwrap().extend(answers);
        let (said, _) = lost.run(60, |_| ()).await;
        let lost_at = said[0].0;
        assert_eq!(ends(&said), end.map(|end| lost_at + end).into_iter().collect::<Vec<_>>(), "{said:?}");
    }
}

/// The minutes that the last of so many holds took, if the collector finds something else in its record after so many
/// minutes. It looks once a minute, so the record changes half a minute before.
async fn changed_hold(holds: usize, after: u64, sessions: RecordedSessions) -> Option<u64> {
    let lost = Lost::new(limited(20));
    let lose_again = |reads: usize| {
        if reads < holds {
            *lost.backend.loses.lock().unwrap() = Some("first".into());
        }
    };
    let changed = async {
        while lost.backend.ended.lock().unwrap().len() + 1 < holds || lost.backend.unsettled.lock().unwrap().is_empty()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tokio::time::sleep(Duration::from_secs(after * 60 - 30)).await;
        for read in lost.backend.unsettled.lock().unwrap().iter_mut() {
            read.sessions = sessions.clone();
        }
    };
    let ((said, _), ()) = tokio::join!(lost.run(60, lose_again), changed);
    let start = said.iter().rposition(|(_, said)| *said == Said::EndedByTime)?;
    let held = said[..start].iter().rev().take_while(|(_, said)| matches!(said, Said::Held(_)));
    (ends(&said).len() == holds).then(|| said[start].0 - held.last().unwrap().0)
}

/// A question about the read has connections of its own, and one of them may be lost as well.
#[tokio::test(start_paused = true)]
async fn the_wait_goes_on_until_the_session_of_a_lost_question_has_ended_too() {
    let and_a_question = || {
        let mut sessions = limited(20);
        sessions.known.push(limited(5).known.remove(0));
        sessions
    };
    assert_eq!(changed_hold(1, 3, and_a_question()).await, Some(3 + 5));
    // The second hold takes ten minutes, and the question needs only its own five.
    assert_eq!(changed_hold(2, 3, and_a_question()).await, Some(10));
    assert_eq!(changed_hold(2, 8, and_a_question()).await, Some(8 + 5));
    // Nothing was sent after a login that never ended.
    assert_eq!(changed_hold(1, 3, RecordedSessions { logins: 1, ..limited(20) }).await, Some(5));
    assert_eq!(changed_hold(1, 3, RecordedSessions { opening: 1, ..limited(20) }).await, None);
}

#[tokio::test(start_paused = true)]
async fn a_read_that_is_lost_again_doubles_the_next_wait_and_a_complete_one_ends_that() {
    let lost = Lost::new(limited(20));
    let lose_again = |reads: usize| {
        if reads < 4 || reads == 6 {
            *lost.backend.loses.lock().unwrap() = Some("first".into());
        }
    };
    let (said, _) = lost.run(120, lose_again).await;
    let waits = said.windows(2).filter_map(|pair| match pair {
        [(_, before), (_, Said::Held(Some(wait)))] if !matches!(before, Said::Held(_)) => Some(*wait),
        _ => None,
    });
    let first = said.iter().find_map(|(_, said)| if let Said::Held(wait) = said { *wait } else { None });
    assert_eq!(first.into_iter().chain(waits).collect::<Vec<_>>(), [5, 10, 20, 40, 5], "{said:?}");
}

#[tokio::test(start_paused = true)]
async fn a_pool_that_never_answers_completely_gets_three_reads_and_then_a_long_wait() {
    let lost = Lost::new(limited(20));
    let incomplete = |reads: usize| {
        *lost.backend.status.lock().unwrap() = match reads {
            1..=4 => CollectionStatus::Incomplete(CollectionStop::TimedOut),
            _ => CollectionStatus::Complete,
        }
    };
    let (said, reads) = lost.run(60, incomplete).await;
    let end = ends(&said)[0];
    let tries = &reads[1..4];
    assert!(tries[0] >= end && tries.windows(2).all(|pair| pair[1] > pair[0]), "one a minute at most: {reads:?}");
    let paused = said.iter().find(|(_, said)| matches!(said, Said::Paused(_))).unwrap();
    assert_eq!(*paused, (tries[2], Said::Paused(10)));
    assert!(reads[4] >= tries[2] + 10, "{reads:?}");
    assert_eq!(said.last().unwrap(), &(tries[2] + 10, Said::TriedAgain));
    assert!(reads.len() > 6, "the pool goes on after a complete read: {reads:?}");
}
