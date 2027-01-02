//! A source whose answers the test decides, and the files that a capture of it writes.
use super::*;
use async_trait::async_trait;
use culprit_evidence::analytical::test_support::{FixtureRow, FixtureSource};
use culprit_model::{Roster, error_detail::CollectionStop, plan::digest, test_support::profile};
use culprit_protocol::{
    CaptureFileDomain, CollectedFile, CollectionBudget, CollectionReadFields, ReadInterval, ReferenceCoverage,
    SourceDomain, TelemetryStream,
    collector_outbox::{CaptureReferences, RecordReferences},
};
use serde_json::json;

pub const STREAM: TelemetryStream = TelemetryStream::ResourceSamples;

/// A request is only its limits.
#[derive(Debug)]
pub struct Samples;
impl SourceDomain for Samples {
    type Request = CollectionBudget;
    type Description = FixtureSource;
    type Row = FixtureRow;
    type ReadMetrics = ();
    type Completion = ();

    fn budget(request: &CollectionBudget) -> &CollectionBudget {
        request
    }
    fn validate_request(_: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn source_streams(_: &CollectionBudget) -> &'static [TelemetryStream] {
        &[STREAM]
    }
    fn interval(_: &CollectionBudget) -> Option<ReadInterval> {
        None
    }
    fn describe(_: &CollectionBudget, _: &FixtureSource) -> Result<()> {
        Ok(())
    }
}
impl CaptureFileDomain for Samples {
    type Investigation = ();

    fn streams(request: &CollectionBudget) -> &'static [TelemetryStream] {
        Self::source_streams(request)
    }
    fn is_snapshot(_: &CollectionBudget) -> bool {
        false
    }
    fn validate_investigation(_: &CollectionBudget, (): &()) -> bool {
        true
    }
    fn complete(description: &FixtureSource, (): ()) -> Result<Option<FixtureSource>> {
        Ok(Some(description.clone()))
    }
    fn matches_file_counts(_: &FixtureSource, _: &[CollectedFile]) -> bool {
        true
    }
    fn coverage_stop(_: &FixtureSource) -> Option<CollectionStop> {
        None
    }
    fn incomplete_references(_: &CollectionBudget) -> CollectionStop {
        CollectionStop::MissingDefinitions
    }
    fn valid_read_metrics((): &()) -> bool {
        true
    }
}
impl CaptureReadDomain for Samples {
    type Intent = ();
    type References = NoReferences;

    fn visit_capture_prerequisites(_: &CollectionBudget, _: &mut dyn FnMut(&CaptureIdentity)) {}
    fn investigation((): &(), _: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn has_unconfirmed_work((): &()) -> bool {
        false
    }
    fn completion_verified((): &()) -> bool {
        true
    }
}

/// A sample refers to nothing.
#[derive(Default)]
pub struct NoReferences;
impl RecordReferences<FixtureRow> for NoReferences {
    fn accepts(&self, _: &FixtureRow) -> bool {
        true
    }
    fn record(&mut self, _: &FixtureRow) {}
}
impl CaptureReferences<FixtureRow> for NoReferences {
    fn accepts_page(&self, _: &[FixtureRow]) -> bool {
        true
    }
    fn coverage(&self, complete: bool, _: Option<&FixtureSource>) -> ReferenceCoverage {
        ReferenceCoverage { complete, integrity_complete: complete, ..ReferenceCoverage::default() }
    }
}

pub fn source() -> FixtureSource {
    FixtureSource { owner: profile::ID, scope_id: digest(b"scripted source") }
}
/// The sample of this second part.
pub fn sample(millisecond: u32) -> FixtureRow {
    let at = format!("2024-01-01T10:00:01.{millisecond:03}Z");
    let sample = json!({"stream": STREAM, "data": {"at": at, "data_io_accounting": "unknown"}});
    serde_json::from_value(sample).unwrap()
}
pub fn roster() -> Roster {
    Roster::new([&profile::PROFILE], &[]).unwrap()
}

/// What the source answers, and how its session ends.
#[derive(Clone)]
pub struct Script {
    pub description: Result<FixtureSource>,
    pub samples: Result<Vec<FixtureRow>>,
    pub shutdown: SourceShutdown,
}
#[async_trait]
impl CaptureSource<Samples> for Script {
    async fn describe(&mut self) -> Result<FixtureSource> {
        self.description.clone()
    }
    async fn read_page(
        &mut self,
        _: TelemetryStream,
        _: Option<&str>,
    ) -> Result<CollectionReadFields<FixtureRow, String>> {
        let records = self.samples.clone()?;
        Ok(CollectionReadFields::Page { records, next_cursor: None })
    }
    async fn finish(&mut self) -> Result<()> {
        Ok(())
    }
    async fn close(&mut self) -> SourceShutdown {
        self.shutdown
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        None
    }
    fn query_count(&self) -> u32 {
        1
    }
}
#[async_trait]
impl SourceFactory<Samples> for Script {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<Samples>> {
        Arc::new(roster())
    }
    async fn open(&self, _: &CollectionBudget) -> Result<Box<dyn CaptureSource<Samples>>> {
        Ok(Box::new(self.clone()))
    }
}
