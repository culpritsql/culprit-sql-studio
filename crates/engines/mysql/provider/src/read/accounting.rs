use super::*;
#[derive(Clone)]
pub(crate) struct Accounting {
    pub(super) budget: CollectionBudget,
    pub(super) time: ReadTime,
    pub(super) queries: Arc<AtomicU32>,
    pub(super) metrics: ReadMetricsRecorder,
    pub(super) observation: Option<culprit_read::ReaderCheckpoint>,
    pub(super) connection_work: Option<ReadConnectionRecorder>,
    connection_generation: Arc<std::sync::atomic::AtomicU64>,
}
impl Accounting {
    pub(crate) fn query_count(&self) -> u32 {
        self.queries.load(Ordering::Acquire)
    }

    /// Cancellation remains admitted after an ordinary read budget expires, but its work still appears in cost
    /// diagnostics and query counts. Suppressing cleanup at the limit could leave the database request running.
    pub(crate) fn control_query(&self, sql: &str) -> ControlQuery {
        self.queries.fetch_add(1, Ordering::AcqRel);
        let template = self.metrics.begin(sql);
        self.publish();
        ControlQuery {
            accounting: self.clone(),
            metrics: self.metrics.clone(),
            template,
            started: std::time::Instant::now(),
            progress: ReadProgress::default(),
            finished: false,
        }
    }
    pub(crate) fn new(budget: CollectionBudget, record: SessionRecord) -> Self {
        Self {
            time: ReadTime::new(&budget, record),
            budget,
            queries: Arc::new(AtomicU32::new(0)),
            metrics: ReadMetricsRecorder::with_grammar(crate::DRIVER.owner().grammar()),
            observation: None,
            connection_work: None,
            connection_generation: Default::default(),
        }
    }
    pub(super) fn with_statement_timeout(&self, timeout: Duration) -> Self {
        let mut accounting = self.clone();
        accounting.budget.statement_timeout_ms = timeout.as_millis() as u32;
        accounting
    }
    /// For one statement that asks who a connection is. It has to end when the reader does, and isn't one of its reads.
    pub(super) fn aside(&self) -> Self {
        let budget = CollectionBudget { max_queries: 1, ..culprit_read::QuestionSessions::budget() };
        Self { time: self.time.clone(), ..Self::new(budget, SessionRecord::default()) }
    }
    pub(super) fn snapshot(&self) -> Option<ClientReadMetrics> {
        let mut metrics = self.metrics.snapshot()?;
        metrics.connection_work = self.connection_work.as_ref().and_then(|work| work.snapshot()).map(Box::new);
        Some(metrics)
    }
    pub(super) fn stopped_read(&self) -> culprit_model::error::StoppedRead {
        self.metrics.stopped_read(Some(Duration::from_millis(self.budget.statement_timeout_ms.into())))
    }
    pub(super) fn publish(&self) {
        if let Some(observer) = &self.observation {
            observer(self.queries.load(Ordering::Acquire), self.snapshot());
        }
    }
    pub(super) fn acquired(&self, attempt: Option<&ReadConnectionAttemptRecorder>) {
        let generation = self.connection_generation.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if let Some(attempt) = attempt {
            attempt.acquired(generation);
        }
    }
    pub(super) fn connection_generation(&self) -> Option<u64> {
        let generation = self.connection_generation.load(Ordering::Acquire);
        (generation > 0).then_some(generation)
    }
    pub(super) fn remaining(&self) -> Result<Duration> {
        let remaining = self.time.remaining().min(Duration::from_millis(self.budget.statement_timeout_ms.into()));
        if remaining.is_zero() { Err(CollectionStop::TimedOut.error()) } else { Ok(remaining) }
    }
    pub(super) fn queries_left(&self) -> u32 {
        self.budget.max_queries.saturating_sub(self.queries.load(Ordering::Acquire))
    }
    pub(super) fn admit(&self) -> Result<()> {
        self.remaining()?;
        let mut queries = self.queries.load(Ordering::Acquire);
        loop {
            if queries >= self.budget.max_queries {
                return Err(CollectionStop::QueryLimit.error());
            }
            match self.queries.compare_exchange_weak(queries, queries + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.publish();
                    return Ok(());
                }
                Err(current) => queries = current,
            }
        }
    }
}
pub(crate) struct ControlQuery {
    accounting: Accounting,
    metrics: ReadMetricsRecorder,
    template: Option<String>,
    started: std::time::Instant,
    progress: ReadProgress,
    finished: bool,
}
impl ControlQuery {
    pub(crate) fn complete<T>(mut self, result: &mysql_async::Result<T>, rows: u64, bytes: u64) {
        self.progress.rows.store(rows, Ordering::Release);
        self.progress.bytes.store(bytes, Ordering::Release);
        self.metrics.finish_cleanup(
            self.template.as_deref(),
            self.started.elapsed(),
            &self.progress,
            &ReadTaskOutcome {
                failed: result.is_err(),
                unconfirmed: !crate::cancellation::response_completed(result),
                ..Default::default()
            },
        );
        self.finished = true;
        self.accounting.publish();
    }
}
impl Drop for ControlQuery {
    fn drop(&mut self) {
        if !self.finished {
            self.metrics.finish_cleanup(
                self.template.as_deref(),
                self.started.elapsed(),
                &self.progress,
                &ReadTaskOutcome { failed: true, cancelled: true, unconfirmed: true, ..Default::default() },
            );
            self.accounting.publish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unobserved_native_acquisition_generations_are_positive_shared_and_independent_of_sql_counts() {
        let accounting = Accounting::new(CollectionBudget::default(), SessionRecord::default());
        assert_eq!(accounting.connection_generation(), None);
        accounting.acquired(None);
        assert_eq!(accounting.connection_generation(), Some(1));
        let another = accounting.clone();
        another.acquired(None);
        assert_eq!(accounting.connection_generation(), Some(2));
        assert_eq!(accounting.queries.load(Ordering::Acquire), 0, "native handshakes are not invented SQL");
    }
    #[test]
    fn the_statement_that_ran_out_of_time_stays_the_end_of_the_read_while_it_is_cancelled() {
        use culprit_model::{error::TimeLimit, plan::digest};
        let accounting =
            Accounting::new(CollectionBudget { statement_timeout_ms: 1_000, ..Default::default() }, Default::default());
        for (sql, elapsed_ms, limit) in
            [("SELECT 1", 1_000, TimeLimit::Statement), ("SELECT 2", 999, TimeLimit::Capture)]
        {
            let id = accounting.metrics.begin(sql);
            let outcome = ReadTaskOutcome::stopped(culprit_protocol::CollectionStop::TimedOut);
            accounting.metrics.finish(id.as_deref(), Duration::from_millis(elapsed_ms), &Default::default(), &outcome);
            accounting.control_query("KILL QUERY ?").complete(&Ok::<(), mysql_async::Error>(()), 0, 0);
            drop(accounting.control_query("KILL QUERY ?"));
            let read = accounting.stopped_read();
            assert_eq!(read.statement.unwrap().template_id, digest(sql.as_bytes()));
            assert_eq!(read.limit, Some(limit));
        }
    }
    #[test]
    fn abandoning_a_control_guard_retains_unknown_original_cause_and_unconfirmed_accounting() {
        let accounting = Accounting::new(CollectionBudget::default(), SessionRecord::default());
        drop(accounting.control_query("SELECT private_control_guard_canary"));
        let metrics = accounting.snapshot().unwrap();
        assert!(metrics.is_valid());
        assert_eq!(metrics.active_tasks, 0);
        assert_eq!(accounting.queries.load(Ordering::Acquire), 1);
        let metric = &metrics.templates[0];
        assert_eq!((metric.completed_tasks, metric.failures), (1, 1));
        assert_eq!((metric.cancellations, metric.unconfirmed_cancellations), (1, 1));
        assert!(metric.stop_causes.is_empty());
    }
}
