//! The fleet while its own work fails for a reason that nobody planned for: the polls go on. Only what the journal can't
//! record any more ends it.
use super::*;
use crate::collector::fleet::FleetRunner;
use culprit_collector::{
    ending::{Ended, Ending},
    failing::Stage,
};
use culprit_protocol::{FleetCollectionEvent, FleetSummary};

/// So many minutes of a service. Its clock is Tokio's.
pub(super) async fn serve(
    runner: &mut FleetRunner<'_>,
    minutes: u64,
    report: impl FnMut(&FleetCollectionEvent) -> Result<()>,
) -> std::result::Result<FleetSummary, Ended> {
    let stop = CancellationToken::new();
    let script = async {
        tokio::time::sleep(Duration::from_secs(60 * minutes)).await;
        stop.cancel();
    };
    let run = async {
        let ended = runner.run_reporting(&stop, None, |_| Ok(()), |_| Ok(()), report).await;
        stop.cancel();
        ended
    };
    tokio::select! {
        ended = run => ended,
        () = async { script.await; std::future::pending().await } => unreachable!("the run ends with the script"),
    }
}

#[tokio::test(start_paused = true)]
async fn the_polls_go_on_while_every_search_for_questions_fails() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    // The list of incidents can't be read. Everything else in the journal can.
    let damage = |files: &mut crate::collector::outbox::Files| {
        let head = "INSERT INTO diagnostic_heads VALUES('damaged',?1,'none','{}','{}','none')";
        files.journal.test_conn().execute(head, [DIAGNOSTIC_CONTROLLER_VERSION]).unwrap();
        Ok(())
    };
    outbox.files.run(|| damage).await.unwrap();
    let records = outbox.records().clone();
    let backend = Backend::new();
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    // Nobody can be told either, which costs nothing.
    let deaf = |_: &FleetCollectionEvent| Err(Error::invalid("the log is full"));
    let summary = serve(&mut runner, 60, deaf).await.unwrap();
    assert!((55..=62).contains(&summary.attempts), "one a minute: {summary:?}");
    let now = culprit_collector::clock::now().timestamp_millis();
    assert!(records.failing().broken(Stage::Search, now).is_some(), "{:?}", records.failing());
    assert_eq!(records.failing().given_up_in_all(Stage::Search), 0);
}

#[tokio::test(start_paused = true)]
async fn a_schedule_that_cannot_be_saved_ends_the_fleet() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let state = root.path().join("state");
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let reject = "CREATE TRIGGER reject_admission BEFORE UPDATE ON admission_jobs BEGIN SELECT RAISE(ABORT,'no'); END;";
    let mut reads = 0;
    let report = |_: &FleetCollectionEvent| {
        reads += 1;
        if reads == 3 {
            rusqlite::Connection::open(state.join("schedule.sqlite3")).unwrap().execute_batch(reject).unwrap();
        }
        Ok(())
    };
    let ended = serve(&mut runner, 60, report).await.unwrap_err();
    assert_eq!(ended.ending(), Some(Ending::JournalBroken));
    assert_eq!(reads, 3, "nothing is read without a record of it");
}
