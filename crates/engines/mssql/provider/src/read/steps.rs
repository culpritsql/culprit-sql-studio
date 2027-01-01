//! Which part of a read is running, and how long each part took.
use super::{NativeRead, Parameter, ReadResult, SessionEnd};
use crate::value::Rec;
use culprit_model::{
    Result,
    error::{ReadStep, StepTime, StoppedRead},
};
use culprit_mssql_knowledge::session::SqlServerSession;
use culprit_protocol::{CollectionReadFields, SourceShutdown};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
pub(crate) struct Steps {
    taken: Vec<(ReadStep, Duration)>,
    running: Option<(ReadStep, Instant)>,
    pages: u32,
    /// The part that didn't reach its end.
    stopped: Option<ReadStep>,
    /// Whether it ended because the reader couldn't use an answer.
    refused: bool,
}

impl Steps {
    pub(crate) fn begin(&mut self, step: ReadStep) {
        self.pages += u32::from(step == ReadStep::Page);
        self.running = Some((step, Instant::now()));
    }

    pub(crate) fn complete(&mut self) {
        let Some((step, began)) = self.running.take() else { return };
        match self.taken.iter_mut().find(|(known, _)| *known == step) {
            Some((_, took)) => *took += began.elapsed(),
            None => self.taken.push((step, began.elapsed())),
        }
    }

    /// The clock of the running part ends with its error. Neither storing it nor stopping the server counts.
    pub(crate) fn ended<T>(&mut self, read: Result<T>) -> Result<T> {
        if let Err(error) = &read {
            self.refused = error.refused_answer().is_some();
            self.stop();
        }
        read
    }

    /// One call of the reader is over, and with it the part that it was in.
    pub(crate) fn settled<T>(&mut self, read: Result<T>) -> Result<T> {
        let read = self.ended(read);
        self.complete();
        read
    }

    /// The same for a page. One that says why its stream stopped is no error, but its part didn't reach its end either.
    pub(crate) fn settled_page<R, C>(
        &mut self,
        page: Result<CollectionReadFields<R, C>>,
    ) -> Result<CollectionReadFields<R, C>> {
        if matches!(page, Ok(CollectionReadFields::Stopped(_))) {
            self.stop();
        }
        self.settled(page)
    }

    pub(crate) fn stop(&mut self) {
        if let Some((step, _)) = self.running {
            self.stopped = Some(step);
        }
        self.complete();
    }

    /// For a reader of several streams. The pages counted here are those of all streams together, so they don't name one.
    /// The collector knows the stream that it asked for, and its page.
    pub(crate) fn stopped_in_streams(&self, session: SessionEnd) -> StoppedRead {
        StoppedRead { page: None, ..self.stopped_read(session) }
    }

    /// A connection opens with a statement, so its time is taken out of the part that needed it.
    pub(crate) fn stopped_read(&self, session: SessionEnd) -> StoppedRead {
        let SessionEnd { statement, answered, limit, connecting, connected } = session;
        let (mut steps, mut stopped) = (self.taken.clone(), self.stopped);
        if let Some(took) = connecting {
            if connected {
                steps.iter_mut().take(1).for_each(|(_, first)| *first = first.saturating_sub(took));
                steps.insert(0, (ReadStep::Connect, took));
            } else {
                match steps.last_mut() {
                    Some((step, _)) => *step = ReadStep::Connect,
                    None => steps.push((ReadStep::Connect, took)),
                }
                stopped = Some(ReadStep::Connect);
            }
        }
        let time = |(step, took): (ReadStep, Duration)| StepTime { step, elapsed_ms: took.as_secs_f64() * 1000.0 };
        StoppedRead {
            step: stopped,
            page: (stopped == Some(ReadStep::Page)).then_some(self.pages),
            // The collector asked for them.
            stream: None,
            interval: None,
            statement: statement.or(answered.filter(|_| self.refused)),
            limit,
            // The error itself says which answer it was.
            refused: None,
            stop_confirmed: true,
            steps: steps.into_iter().map(time).collect(),
        }
    }
}

/// A session on which one declaration makes the whole read. The declaration says when its next part begins.
pub(crate) struct Stepped<R> {
    pub(super) session: R,
    steps: Steps,
}

impl<R: NativeRead> Stepped<R> {
    pub(super) fn new(session: R) -> Self {
        Self { session, steps: Steps::default() }
    }

    pub(super) fn ended<T>(&mut self, read: Result<T>) -> Result<T> {
        self.steps.settled(read)
    }

    pub(super) fn stopped_read(&self) -> StoppedRead {
        self.steps.stopped_read(self.session.session_end())
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> SqlServerSession for Stepped<R> {
    fn begin_step(&mut self, step: ReadStep) {
        self.steps.complete();
        self.steps.begin(step);
    }
    fn read_binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.session.read_binding()
    }
    fn observe_session_work(&mut self, observation: culprit_mssql_knowledge::session_work::Observation) {
        self.session.observe_session_work(observation);
    }
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.session.declared_use()
    }
    fn when_busy(&self) -> culprit_protocol::recipes::WhenBusy {
        self.session.when_busy()
    }
    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        self.session.measured_loads(loads);
    }
    fn engine(&self) -> culprit_model::Engine {
        self.session.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        self.session.query(sql, parameters, row_limit).await
    }
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        self.session.query_results(sql, parameters, row_limits).await
    }
    fn queries(&self) -> u32 {
        self.session.queries()
    }
    fn now(&self) -> std::time::Instant {
        self.session.now()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.session.connection_generation()
    }
    async fn close(&mut self) -> SourceShutdown {
        // A read that was dropped while it waited stopped in the part that was still running.
        self.steps.stop();
        self.session.close().await
    }
}

#[cfg(test)]
mod tests;
