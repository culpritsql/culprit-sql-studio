//! One query budget and native-template accounting span setup, metadata and transaction cleanup.
use culprit_model::Result;
use culprit_protocol::CollectionStop;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::{ReadConnectionRecorder, ReadMetricsRecorder, ReadProgress, ReadTaskOutcome};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

#[derive(Clone)]
pub(crate) struct FileAccounting {
    queries: Arc<AtomicU32>,
    maximum: u32,
    metrics: ReadMetricsRecorder,
    observer: Option<super::FileReadCheckpoint>,
    connection_work: Option<ReadConnectionRecorder>,
}

impl FileAccounting {
    pub(crate) fn new(maximum: u32) -> Self {
        Self::with_metrics(maximum, ReadMetricsRecorder::with_grammar(crate::DRIVER.owner().grammar()))
    }
    pub(super) fn with_grammar(maximum: u32, grammar: &'static culprit_model::dialect::GrammarProfile) -> Self {
        Self::with_metrics(maximum, ReadMetricsRecorder::with_grammar(grammar))
    }
    fn with_metrics(maximum: u32, metrics: ReadMetricsRecorder) -> Self {
        Self { queries: Arc::new(AtomicU32::new(0)), maximum, metrics, observer: None, connection_work: None }
    }
    pub(super) fn observe(&mut self, observation: super::FileReadObservation) -> culprit_read::StatementSettlement {
        self.observer = Some(observation.checkpoint);
        self.connection_work = Some(Default::default());
        self.publish();
        observation.settle
    }
    pub(crate) fn connection_work(&self) -> Option<&ReadConnectionRecorder> {
        self.connection_work.as_ref()
    }
    pub(super) fn publish(&self) {
        if let Some(observer) = &self.observer {
            let (queries, metrics) = self.snapshot();
            observer(queries, metrics);
        }
    }
    pub(crate) fn statement<T>(
        &self,
        sql: &str,
        progress: &ReadProgress,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.queries
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| (count < self.maximum).then(|| count + 1))
            .map_err(|_| CollectionStop::QueryLimit.error())?;
        self.record(sql, progress, work, ReadMetricsRecorder::finish)
    }
    // Cleanup still runs when the source has exhausted its query allowance.
    pub(crate) fn cleanup<T>(&self, sql: &str, progress: &ReadProgress, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.record(sql, progress, work, ReadMetricsRecorder::finish_cleanup)
    }
    fn record<T>(
        &self,
        sql: &str,
        progress: &ReadProgress,
        work: impl FnOnce() -> Result<T>,
        finish: fn(&ReadMetricsRecorder, Option<&str>, std::time::Duration, &ReadProgress, &ReadTaskOutcome),
    ) -> Result<T> {
        let id = self.metrics.begin(sql);
        self.publish();
        let started = std::time::Instant::now();
        let result = work();
        progress.drained.store(result.is_ok(), Ordering::Relaxed);
        let outcome = match result.as_ref().err().and_then(|error| error.detail.as_ref()) {
            Some(culprit_model::ErrorDetail::CollectionStopped(reason)) => ReadTaskOutcome::stopped(*reason),
            _ => ReadTaskOutcome { failed: result.is_err(), ..Default::default() },
        };
        finish(&self.metrics, id.as_deref(), started.elapsed(), progress, &outcome);
        self.publish();
        result
    }
    /// One deadline spans all statements of a file, so no statement has a limit of its own.
    pub(crate) fn stopped_read(&self) -> culprit_model::error::StoppedRead {
        self.metrics.stopped_read(None)
    }
    pub(crate) fn snapshot(&self) -> (u32, Option<ClientReadMetrics>) {
        let metrics = self.metrics.snapshot().map(|mut metrics| {
            metrics.connection_work = self.connection_work.as_ref().and_then(|work| work.snapshot()).map(Box::new);
            metrics
        });
        (self.queries.load(Ordering::Relaxed), metrics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        Error, ErrorCode,
        error::{StoppedRead, TimeLimit},
        plan::digest,
    };
    use culprit_protocol::ReadStopCount;

    #[test]
    fn explicit_statement_budget_stops_are_retained_without_running_sql() {
        for reason in
            [CollectionStop::ByteLimit, CollectionStop::RowLimit, CollectionStop::TimedOut, CollectionStop::Cancelled]
        {
            let accounting = FileAccounting::new(1);
            let error = accounting
                .statement("SELECT private_owner_budget", &ReadProgress::default(), || Err::<(), _>(reason.error()))
                .unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), reason);
            let (queries, metrics) = accounting.snapshot();
            let metrics = metrics.unwrap();
            assert_eq!(queries, 1);
            assert!(metrics.is_valid());
            assert_eq!(metrics.templates[0].stop_causes, [ReadStopCount { reason, tasks: 1 }]);
            assert_eq!(metrics.templates[0].unconfirmed_cancellations, 0);
        }
    }

    #[test]
    fn the_statement_that_ended_the_read_stays_its_end_when_a_rollback_follows() {
        let refused = || Err::<(), _>(Error::new(ErrorCode::QueryFailed, "refused"));
        for (end, limit) in [(CollectionStop::TimedOut, Some(TimeLimit::Capture)), (CollectionStop::Cancelled, None)] {
            let accounting = FileAccounting::new(2);
            let progress = ReadProgress::default();
            accounting.statement("SELECT 1", &progress, || Ok(())).unwrap();
            assert_eq!(accounting.stopped_read(), StoppedRead::ended(), "nothing has failed yet");
            accounting.statement("SELECT 2", &progress, || Err::<(), _>(end.error())).unwrap_err();
            accounting.cleanup("ROLLBACK", &progress, || Ok(())).unwrap();
            accounting.cleanup("ROLLBACK", &progress, refused).unwrap_err();
            let read = accounting.stopped_read();
            assert_eq!(read.statement.unwrap().template_id, digest(b"SELECT 2"));
            assert_eq!(read.limit, limit);
            // Its cost still counts.
            let (queries, metrics) = accounting.snapshot();
            assert_eq!((queries, metrics.unwrap().templates.len()), (4, 3));
        }
        let accounting = FileAccounting::new(1);
        accounting.statement("SELECT 3", &ReadProgress::default(), refused).unwrap_err();
        let read = accounting.stopped_read();
        assert_eq!((read.statement.unwrap().template_id, read.limit), (digest(b"SELECT 3"), None));
    }

    #[test]
    fn native_errors_and_unknown_cancellation_trigger_never_become_original_owner_requests() {
        for error in [
            Error::new(ErrorCode::PermissionDenied, "read only"),
            Error::new(ErrorCode::Timeout, "native busy or interrupted"),
            Error::new(ErrorCode::QueryFailed, "late protocol error"),
            CollectionStop::CancellationUnconfirmed.error(),
        ] {
            let accounting = FileAccounting::new(1);
            accounting
                .statement("SELECT private_native_error", &ReadProgress::default(), || Err::<(), _>(error))
                .unwrap_err();
            let metrics = accounting.snapshot().1.unwrap();
            assert!(metrics.is_valid());
            assert_eq!(metrics.templates[0].failures, 1);
            assert!(metrics.templates[0].stop_causes.is_empty());
        }
    }

    #[test]
    fn cleanup_keeps_the_original_cause_after_the_ordinary_query_allowance_is_spent() {
        let accounting = FileAccounting::new(1);
        accounting.statement("SELECT one", &ReadProgress::default(), || Ok(())).unwrap();
        accounting
            .cleanup("ROLLBACK", &ReadProgress::default(), || Err::<(), _>(CollectionStop::ByteLimit.error()))
            .unwrap_err();
        let (queries, metrics) = accounting.snapshot();
        let metrics = metrics.unwrap();
        assert_eq!(queries, 2);
        assert!(metrics.is_valid());
        let cleanup = metrics.templates.iter().find(|metric| metric.template_id == digest(b"ROLLBACK")).unwrap();
        assert_eq!(cleanup.stop_causes, [ReadStopCount { reason: CollectionStop::ByteLimit, tasks: 1 }]);
    }
}
