use crate::collector::fleet::{FleetJournal, FleetRunner, accept_database, test_support::*};
use culprit_collector::service::SourceNotice;
use culprit_core::telemetry::{FleetInventory, ScheduledCollection, SnapshotDataset};
use culprit_model::{DatabaseIdentity, Error, ErrorDetail, error_detail::CollectionStop};
use culprit_protocol::{CollectionStatus, FleetCollectionEvent};
use std::sync::Mutex;
use tokio_util::sync::CancellationToken;

fn settings() -> FleetInventory {
    servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings })
}
fn generation(incarnation: &str) -> DatabaseIdentity {
    let database = Backend::new().database.into_inner().unwrap();
    DatabaseIdentity { incarnation: Some(incarnation.into()), ..database }
}
fn reads(backend: &Backend, connection: &str) -> usize {
    backend.reads.lock().unwrap().iter().filter(|read| *read == connection).count()
}
fn kind(notice: &SourceNotice) -> (&'static str, String, Option<String>) {
    match notice {
        SourceNotice::Changed(change) => {
            ("changed", change.database.connection.clone(), change.database.found.incarnation.clone())
        }
        SourceNotice::Accepted(change) => {
            ("accepted", change.database.connection.clone(), change.database.found.incarnation.clone())
        }
        SourceNotice::Wait(_)
        | SourceNotice::Unreadable(_)
        | SourceNotice::Unusable { .. }
        | SourceNotice::Usable { .. } => {
            panic!("no read was lost")
        }
    }
}

/// "first" and "second" share a pool. Only "first" was created again, so only "first" waits, also after a restart.
#[tokio::test(start_paused = true)]
async fn a_connection_that_leads_to_another_database_waits_alone_until_somebody_accepts_it() {
    for inventory in [
        settings(),
        // Here the discovery finds it, before there is a capture.
        servers(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 }),
    ] {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let mut outbox = outbox(&root.path().join("outbox")).await;
        let backend = Backend::new();
        *backend.elsewhere.lock().unwrap() = Some(("first".into(), generation("old")));
        for restarted in [false, true] {
            let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
            let (stop, notices, refused) = (CancellationToken::new(), Mutex::new(vec![]), Mutex::new(0));
            let mut answered = false;
            let before = reads(&backend, "first");
            let report = |event: &FleetCollectionEvent| {
                if event.connection == "first" {
                    match &event.status {
                        CollectionStatus::Complete if refused.lock().unwrap().eq(&0) => {
                            backend.elsewhere.lock().unwrap().as_mut().unwrap().1 = generation("new");
                        }
                        CollectionStatus::Complete => stop.cancel(),
                        CollectionStatus::Incomplete(stopped) => {
                            assert_eq!(*stopped, CollectionStop::SourceChanged);
                            assert!(event.next_allowed_seconds.is_none(), "there is no time to name");
                            *refused.lock().unwrap() += 1;
                        }
                    }
                } else {
                    assert_eq!(event.status, CollectionStatus::Complete, "{}", event.connection);
                }
                let others = ["second", "other"].map(|name| reads(&backend, name));
                if *refused.lock().unwrap() == 1 && others.iter().all(|count| *count >= if restarted { 9 } else { 4 }) {
                    if restarted && !answered {
                        answered = true;
                        // A command of another process does this while the collector runs.
                        let accepted = accept_database(&state, "first").unwrap();
                        assert_eq!(accepted.found.incarnation.as_deref(), Some("new"));
                    } else if !restarted {
                        stop.cancel();
                    }
                }
                Ok(())
            };
            let notice = |notice: &SourceNotice| {
                notices.lock().unwrap().push(kind(notice));
                Ok(())
            };
            let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
            runner.run_reporting(&stop, None, |_| Ok(()), notice, report).await.unwrap();
            let changed = ("changed", "first".to_owned(), Some("new".to_owned()));
            let accepted = ("accepted", "first".to_owned(), Some("new".to_owned()));
            let expected = if restarted { vec![changed, accepted] } else { vec![changed] };
            assert_eq!(*notices.lock().unwrap(), expected);
            assert_eq!(*refused.lock().unwrap(), 1, "one read finds out, and then none is tried");
            if restarted {
                assert_eq!(reads(&backend, "first"), before + 2, "one look, and one read after the answer");
            }
        }
        // Nothing waits for an answer any more.
        assert!(accept_database(&state, "first").is_err());
    }
}

/// A corrected connection goes on where it was, without any command.
#[tokio::test(start_paused = true)]
async fn a_corrected_connection_goes_on_after_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let (state, inventory) = (root.path().join("state"), settings());
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    for (database, notices) in [("old", 0), ("wrong", 1), ("old", 0)] {
        *backend.elsewhere.lock().unwrap() = Some(("first".into(), generation(database)));
        let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
        let (stop, mut seen, before) = (CancellationToken::new(), 0, reads(&backend, "first"));
        let report = |event: &FleetCollectionEvent| {
            if event.connection == "first" {
                assert_eq!(event.status == CollectionStatus::Complete, notices == 0, "{database}");
            }
            if reads(&backend, "first") > before && reads(&backend, "other") >= 6 {
                stop.cancel();
            }
            Ok(())
        };
        let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        let notice = |notice: &SourceNotice| {
            assert_eq!(kind(notice).0, "changed");
            seen += 1;
            Ok(())
        };
        runner.run_reporting(&stop, None, |_| Ok(()), notice, report).await.unwrap();
        assert_eq!(seen, notices, "{database}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_run_with_a_fixed_amount_of_work_ends_with_the_databases_that_wait_for_an_answer() {
    let root = tempfile::tempdir().unwrap();
    let (state, mut inventory) = (root.path().join("state"), settings());
    inventory.targets.truncate(1);
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let report = |_: &FleetCollectionEvent| {
        *backend.elsewhere.lock().unwrap() = Some(("first".into(), generation("new")));
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let ended = runner.run_reporting(&CancellationToken::new(), Some(10), |_| Ok(()), |_| Ok(()), report).await;
    let error = Error::from(ended.unwrap_err());
    assert!(matches!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::SourceChanged))));
    let state = state.display().to_string();
    for part in ["first", "fixture (loopback.invalid:1433)", "fixture (loopback.invalid:1433, new)", &state] {
        assert!(error.message.contains(part), "{part}: {}", error.message);
    }
    assert_eq!(reads(&backend, "first"), 2);
}
