use super::*;
use crate::collector::{
    capture::{SourceFactory, collect_diagnosed},
    health::CollectorHealth,
};
use culprit_admission::SourceGate;
#[cfg(test)]
use culprit_model::error::{DeclaredRight, SourceRefusal};
use culprit_protocol::{
    CollectionStatus, FleetCollectionEvent, OutboxCaptureState, SourceShutdown, SourceWorkState, TelemetryStream,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
use std::path::PathBuf;

#[derive(Clone, Copy)]
enum Refusal {
    Description,
    FinalHeader,
    Stream,
    /// The server shows nothing of what the read asks for, because the login lacks a right.
    #[cfg(test)]
    Right,
}
struct BackendFor(Refusal);
struct FixtureSource {
    directory: PathBuf,
    refusal: Refusal,
}
struct Reader {
    directory: PathBuf,
    refusal: Refusal,
    description: CollectionDescription,
    records: Vec<TelemetryRecord>,
}
#[async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for FixtureSource {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
    {
        crate::collector::capture::test_capture_admission()
    }

    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let (mut description, records) = culprit_core::telemetry::fixture::recorded::statement_work_original();
        if matches!(self.refusal, Refusal::Description) {
            description.observation = SourceObservation::paged(PagedSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: "2020-01-01T00:00:00Z".into(),
                sources: vec!["settings".into()],
            });
        }
        Ok(Box::new(Reader { directory: self.directory.clone(), refusal: self.refusal, description, records }))
    }
}
#[async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Reader {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        #[cfg(test)]
        if matches!(self.refusal, Refusal::Right) {
            return Err(SourceRefusal::missing_right(&[DeclaredRight::everywhere("SEE THE SERVER")]).into_error());
        }
        Ok(self.description.clone())
    }
    fn query_count(&self) -> u32 {
        1
    }
    async fn read_page(&mut self, stream: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        assert_eq!(stream, TelemetryStream::OperationalSamples);
        Ok(CollectionRead::Page {
            records: std::mem::take(&mut self.records),
            next_cursor: matches!(self.refusal, Refusal::Stream).then(String::new),
        })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        assert!(matches!(self.refusal, Refusal::FinalHeader));
        Ok(SourceCompletion::Verified)
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        if matches!(self.refusal, Refusal::FinalHeader) {
            use std::io::Write;
            let file = self.directory.join(TelemetryStream::OperationalSamples.file_name());
            std::fs::OpenOptions::new().append(true).open(file).unwrap().write_all(b"x").unwrap();
        }
        SourceShutdown::Quiescent
    }
}
#[async_trait]
impl FleetBackend<BuiltinCaptureFiles> for BackendFor {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    async fn check_lost_read(&self, _: &str) -> culprit_protocol::lost_read::ReadEnd {
        culprit_protocol::lost_read::ReadEnd::Ended
    }
    async fn end_lost_read(&self, _: &str, _: &culprit_protocol::lost_read::RecordedSessions) -> bool {
        true
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads::default())
    }
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn discover(
        &self,
        _: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        unreachable!("snapshot work does not discover intervals")
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        _: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let mut lease = outbox.reserve(connection, &request).await.unwrap();
        let directory = lease.directory().to_owned();
        let id = lease.identity().clone();
        let factory = FixtureSource { directory: directory.clone(), refusal: self.0 };
        let capture = collect_diagnosed(
            &SourceGate::default(),
            &factory,
            request,
            &directory,
            id,
            cancellation,
            Some(&mut lease),
        )
        .await;
        let source_work = SourceWorkState::Quiescent;
        let capture = match capture {
            Ok(capture) => capture,
            Err(error) => {
                lease.finish().await.unwrap();
                return FleetCaptureOutcome { result: Err(error), diagnostic: None, source_work, attempt: None };
            }
        };
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(saved, serde_json::to_value(&capture.manifest).unwrap());
        assert!(saved.get("diagnostic").is_none());
        assert!(saved.get("finished_at").unwrap().is_string());
        lease.finish().await.unwrap();
        FleetCaptureOutcome { result: Ok(capture.manifest), diagnostic: capture.diagnostic, source_work, attempt: None }
    }
}

fn first_job(inventory: &FleetInventory) -> Job {
    periodic_job(Scheduler::new(inventory, "one").unwrap().take_allowed(Duration::ZERO, |_| true).unwrap().unwrap())
}

async fn event_of(inventory: &FleetInventory, job: &Job, refusal: Refusal) -> FleetCollectionEvent {
    let root = tempfile::tempdir().unwrap();
    let journal = FleetJournal::open(&root.path().join("fleet"), inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = BackendFor(refusal);
    let mut storage = CaptureStorage::local(&mut outbox);
    let stop = CancellationToken::new();
    let result = work::execute(&admitted(&backend), &journal, &mut storage, job, &stop, now()).await.unwrap();
    assert!(matches!(result.event.status, CollectionStatus::Incomplete(_)));
    let status = outbox.status(1, None).await.unwrap();
    assert_eq!(status.entries[0].state, OutboxCaptureState::Incomplete);
    assert!(status.entries[0].quarantine_rule.is_none());
    result.event
}

/// Run native lifecycle refusals through the collector, admission, and the fleet event used by the CLI.
pub async fn incomplete_capture_events() -> Vec<(FleetCollectionEvent, &'static str)> {
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::StatementCounters });
    let job = first_job(&inventory);
    let health = CollectorHealth::new(&inventory, "one").unwrap();
    let mut events = Vec::new();
    for (refusal, rule) in [
        (Refusal::Description, "telemetry.request.paged_snapshot_dataset_matches"),
        (Refusal::FinalHeader, "outbox.record_file.size_matches"),
        (Refusal::Stream, "capture.stream.cursor_present"),
    ] {
        let event = event_of(&inventory, &job, refusal).await;
        assert!(event.capture.is_some(), "an ordinary refusal seals an incomplete manifest");
        assert_eq!(event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.locator_in_test()), Some(rule));
        health.collection(&event).unwrap();
        events.push((event, rule));
    }
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    for (_, rule) in &events {
        let series = format!(
            "culprit_collector_failure_diagnostics_total{{operation=\"collection\",locator=\"{rule}\",class=\"\"}} 1"
        );
        assert!(metrics.lines().any(|line| line == series));
    }
    events
}

#[tokio::test]
async fn incomplete_captures_report_the_rule_in_the_fleet_event_and_health() {
    assert_eq!(incomplete_capture_events().await.len(), 3);
}

/// Whoever operates the collector reads the name of the right once, and the metric has it until the server answers.
#[tokio::test]
async fn a_scheduled_read_that_lacks_a_right_names_it_once_and_the_metric_goes_on_naming_it() {
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::StatementCounters });
    let job = first_job(&inventory);
    let health = CollectorHealth::new(&inventory, "one").unwrap();
    for is_new in [true, false] {
        let event = event_of(&inventory, &job, Refusal::Right).await;
        let told = health.collection(&event).unwrap().and_then(|gap| gap.cause);
        assert_eq!(told.is_some_and(|cause| cause.contains("SEE THE SERVER")), is_new);
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(metrics.contains("reason=\"missing-right\",needs=\"SEE THE SERVER\"} 1\n"), "{metrics}");
    }
}
