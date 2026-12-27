//! The collector's own order of its reads: each capture has its number before its read begins, and no other read is open
//! then. Who relies on it stands where the queue gives the numbers, at `CaptureJournal::commit_reservation`.
use super::*;
use crate::collector::{
    capture::{ReadAdmission, SourceFactory, collect_diagnosed, test_capture_admission},
    fleet::{FleetRunner, UnsettledReads},
    outbox::{Outbox, UnsettledCapture},
};
use culprit_admission::SourceGate;
use culprit_core::telemetry::{
    BuiltinCaptureFiles, PagedSnapshotDescription, TelemetrySource, fixture::recorded::statement_work_original,
};
use culprit_protocol::{
    SourceShutdown, TelemetryStream,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::{ReadEnd, RecordedSessions},
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Debug)]
enum Step {
    /// The first statement goes out, and this is the newest capture that the queue knows.
    Begins(Number),
    Ends,
    /// What the read found is saved under this name.
    Saved(CaptureIdentity),
}
#[derive(Debug, PartialEq)]
struct Number {
    observation_id: String,
    epoch: i64,
    sequence: i64,
}

/// A server that takes its time, and the collector's queue beside it.
#[derive(Clone)]
struct Slow {
    journal: PathBuf,
    steps: Arc<Mutex<Vec<Step>>>,
}
impl Slow {
    fn note(&self, step: Step) {
        self.steps.lock().unwrap().push(step);
    }
    fn newest(&self) -> Number {
        let queue = rusqlite::Connection::open(&self.journal).unwrap();
        let newest = "SELECT observation_id,epoch,sequence FROM captures ORDER BY epoch DESC,sequence DESC LIMIT 1";
        let number = queue.query_row(newest, [], |row| {
            Ok(Number { observation_id: row.get(0)?, epoch: row.get(1)?, sequence: row.get(2)? })
        });
        number.expect("a read without a number")
    }
}

struct Factory<'a> {
    server: Slow,
    admission: &'a ReadAdmission<'a>,
}
struct Read {
    server: Slow,
    dataset: SnapshotDataset,
}
#[async_trait]
impl SourceFactory<BuiltinCaptureFiles> for Factory<'_> {
    fn capture_admission(&self) -> Arc<dyn crate::collector::capture::CaptureAdmission<BuiltinCaptureFiles>> {
        test_capture_admission()
    }
    fn admission(&self) -> Option<&ReadAdmission<'_>> {
        Some(self.admission)
    }
    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let CollectionSelection::Snapshot { dataset, .. } = &request.selection else {
            panic!("only snapshots are read")
        };
        Ok(Box::new(Read { server: self.server.clone(), dataset: *dataset }))
    }
}
#[async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Read {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.server.note(Step::Begins(self.server.newest()));
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (mut description, _) = statement_work_original();
        if self.dataset != SnapshotDataset::StatementCounters {
            description.observation = SourceObservation::paged(PagedSnapshotDescription {
                dataset: self.dataset,
                observed_from: "2020-01-01T00:00:00Z".into(),
                sources: vec!["settings".into()],
            });
        }
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        1
    }
    async fn read_page(&mut self, _: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        Ok(CollectionRead::Page { records: vec![], next_cursor: None })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        Ok(SourceCompletion::Verified)
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.server.note(Step::Ends);
        SourceShutdown::Quiescent
    }
}

#[async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Slow {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads::default())
    }
    async fn check_lost_read(&self, _: &str) -> ReadEnd {
        unreachable!("every read of this server ends")
    }
    async fn end_lost_read(&self, _: &str, _: &RecordedSessions) -> bool {
        unreachable!("every read of this server ends")
    }
    async fn discover(
        &self,
        _: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        unreachable!("a snapshot has no history")
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let mut lease = outbox.reserve(connection, &request).await.unwrap();
        let (directory, identity) = (lease.directory().to_owned(), lease.identity().clone());
        let (gate, source) = (SourceGate::default(), Factory { server: self.clone(), admission: &admission.start });
        let capture =
            collect_diagnosed(&gate, &source, request, &directory, identity, cancellation, Some(&mut lease)).await;
        let capture = capture.unwrap();
        lease.finish().await.unwrap();
        self.note(Step::Saved(capture.manifest.capture.clone()));
        FleetCaptureOutcome {
            result: Ok(capture.manifest),
            diagnostic: capture.diagnostic,
            source_work: SourceWorkState::Quiescent,
            attempt: None,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_begins_with_its_number_in_the_queue_and_after_the_read_before_it_has_ended() {
    let root = tempfile::tempdir().unwrap();
    // Two reads of one database, and both are always due at the same time.
    let mut inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::StatementCounters });
    let mut settings = inventory.targets[0].schedules[0].clone();
    settings.id = "settings".into();
    settings.collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings };
    inventory.targets[0].schedules.push(settings);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let queue = root.path().join("outbox");
    let mut outbox = outbox(&queue).await;
    let server = Slow { journal: queue.join("journal.sqlite3"), steps: Arc::default() };
    let mut runner = FleetRunner::new(&server, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run(&CancellationToken::new(), Some(6), |_| Ok(())).await.unwrap();

    let steps = server.steps.lock().unwrap();
    let mut before = None::<&CaptureIdentity>;
    for read in steps.chunks(3) {
        let [Step::Begins(number), Step::Ends, Step::Saved(capture)] = read else {
            panic!("a read began while another one was open: {steps:?}")
        };
        let revision = capture.revision.as_ref().unwrap();
        let saved = [&*capture.observation_id, &*revision.owner_epoch, &*revision.sequence];
        let known = [&*number.observation_id, &*number.epoch.to_string(), &*number.sequence.to_string()];
        assert_eq!(known, saved, "the queue gave the number after the read had begun");
        assert!(before.is_none_or(|before| capture.was_taken_after(before)), "{steps:?}");
        before = Some(capture);
    }
    assert_eq!(steps.len(), 6 * 3);
}
