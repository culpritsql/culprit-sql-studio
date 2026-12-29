//! What a live test does while its server is too busy for it.
use super::*;
use crate::collector::capture::{CaptureAdmission, test_capture_admission};
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionRead, CollectionRequest, TelemetrySource};
use culprit_model::{
    LimitedResource, MeasurementScope,
    error::{StoppedRead, StoppedStatement, TimeLimit},
};
use culprit_protocol::{
    CaptureSource, CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream,
    read_metrics::{ClientReadMetrics, ReadLoads},
};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

#[derive(Clone, Copy, PartialEq)]
enum Trouble {
    TooBusy,
    /// Too busy for the read. What was too high is only with what the read measured, like after a page of Query Store.
    Measured,
    /// Too busy for the read, but nothing says what was too high.
    Silent,
    TooSlow,
    /// Too slow as well, and nobody knows whether the statement still runs.
    StillRunning,
}

/// Has this trouble with the first reads. After that a read fails for a reason that nobody asks again for.
#[derive(Clone)]
struct Busy {
    for_reads: u32,
    trouble: Trouble,
    asked: Arc<AtomicU32>,
}

fn runnable_tasks() -> PressureReading {
    PressureReading {
        scope: MeasurementScope::Server,
        resource: Some(LimitedResource::Cpu),
        metric: Some("runnable_tasks".into()),
        value: Some(9.0),
        limit: Some(4.0),
        sample_age_seconds: Some(0),
    }
}

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for Busy {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        test_capture_admission()
    }
    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(self.clone()))
    }
}

#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Busy {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let is_busy = self.asked.fetch_add(1, Ordering::Relaxed) < self.for_reads;
        Err(match self.trouble {
            _ if !is_busy => CollectionStop::RetentionGap.error(),
            Trouble::TooBusy => runnable_tasks().refusal(),
            Trouble::Measured | Trouble::Silent => CollectionStop::Pressure.error(),
            Trouble::TooSlow | Trouble::StillRunning => CollectionStop::TimedOut.error(),
        })
    }
    fn query_count(&self) -> u32 {
        1
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        let high = if self.trouble == Trouble::Measured { vec![runnable_tasks()] } else { vec![] };
        let metrics = ClientReadMetrics {
            connection_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: ReadLoads { passed: vec![], high },
            templates: vec![],
        };
        Some(metrics.into())
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        let statement = StoppedStatement {
            template_id: "a-slow-statement".into(),
            elapsed_ms: 1_102.0,
            first_row_ms: Some(922.0),
            round_trip_ms: None,
        };
        let is_slow = matches!(self.trouble, Trouble::TooSlow | Trouble::StillRunning);
        is_slow.then(|| StoppedRead { statement: Some(statement), ..StoppedRead::at_limit(TimeLimit::Statement) })
    }
    async fn read_page(&mut self, _: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        panic!("a source that wasn't described has no pages")
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        panic!("a source that wasn't described can't be verified")
    }
    async fn close(&mut self) -> SourceShutdown {
        if self.trouble == Trouble::StillRunning { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
}

/// How the capture ended, and how often the server was asked.
async fn capture(for_reads: u32, trouble: Trouble) -> (culprit_model::Error, u32) {
    let server = Busy { for_reads, trouble, asked: Arc::default() };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let factory = |_: &CaptureIdentity| server.clone();
    let mut captures = OwnedCaptures::new().unwrap();
    let captured = captures.capture("busy", request, &CancellationToken::new(), factory).await;
    (captured.err().expect("no read of this server completes"), server.asked.load(Ordering::Relaxed))
}

#[tokio::test(start_paused = true)]
async fn a_read_that_a_busy_server_put_off_is_asked_again_until_there_is_room() {
    let (error, asked) = capture(3, Trouble::TooBusy).await;
    assert_eq!((CollectionStop::from_error(&error), asked), (CollectionStop::RetentionGap, 4));
}

#[tokio::test(start_paused = true)]
async fn a_load_that_only_the_read_measured_says_why_it_was_put_off() {
    let (error, asked) = capture(3, Trouble::Measured).await;
    assert_eq!((CollectionStop::from_error(&error), asked), (CollectionStop::RetentionGap, 4));
}

#[tokio::test(start_paused = true)]
async fn a_server_that_stays_busy_fails_the_test_with_the_load_that_was_too_high() {
    let (error, asked) = capture(u32::MAX, Trouble::TooBusy).await;
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Pressure);
    assert_eq!(error.diagnostic().unwrap().pressure, Some(runnable_tasks()));
    assert_eq!(u64::from(asked), 1 + LONGEST_REST.as_secs() / ASK_AGAIN_AFTER.as_secs());
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "a read was put off without the load that was too high")]
async fn a_read_that_was_put_off_has_to_say_why() {
    capture(1, Trouble::Silent).await;
}

#[tokio::test(start_paused = true)]
async fn a_read_that_ran_out_of_its_time_is_asked_again_like_at_the_next_polls() {
    let (error, asked) = capture(LATE_POLLS - 1, Trouble::TooSlow).await;
    assert_eq!((CollectionStop::from_error(&error), asked), (CollectionStop::RetentionGap, LATE_POLLS));
}

#[tokio::test(start_paused = true)]
async fn a_read_that_always_runs_out_of_its_time_fails_the_test() {
    let (error, asked) = capture(u32::MAX, Trouble::TooSlow).await;
    assert_eq!((CollectionStop::from_error(&error), asked), (CollectionStop::TimedOut, LATE_POLLS));
    assert_eq!(error.diagnostic().unwrap().stopped_read.as_ref().unwrap().limit, Some(TimeLimit::Statement));
}

#[tokio::test(start_paused = true)]
async fn nobody_asks_again_while_the_last_statement_may_still_run() {
    let (_, asked) = capture(u32::MAX, Trouble::StillRunning).await;
    assert_eq!(asked, 1);
}
