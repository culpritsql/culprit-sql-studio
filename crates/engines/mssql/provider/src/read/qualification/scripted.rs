//! Native-shaped source and observer with a single real aggregate allowance.
use super::*;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_mssql_knowledge::session::SqlServerSession;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU32, Ordering},
};

pub(crate) struct ScriptedSession {
    pub(super) io: FakeRead,
    queries: u32,
    pub(super) generation: u64,
    metrics: crate::read_metrics::Metrics,
    work: session_work::SessionWork,
    pub(super) admission: Arc<Admission>,
    pending: Option<(Option<String>, crate::read_metrics::Progress)>,
    batches: VecDeque<ReadBatch>,
    pub(super) trace: Arc<Mutex<Vec<String>>>,
    pub(super) closed: Arc<AtomicU32>,
    label: &'static str,
}
impl ScriptedSession {
    pub(super) fn new(
        io: FakeRead,
        admission: Arc<Admission>,
        label: &'static str,
        trace: Arc<Mutex<Vec<String>>>,
    ) -> Self {
        Self {
            io,
            queries: 0,
            generation: 1,
            metrics: crate::read_metrics::Metrics::with_grammar(crate::conn::standalone_owner().grammar()),
            work: session_work::SessionWork::default(),
            admission,
            pending: None,
            batches: VecDeque::new(),
            trace,
            closed: Arc::new(AtomicU32::new(0)),
            label,
        }
    }
    fn begin(&mut self, sql: &str) -> ReadResult<()> {
        self.admission.start().map_err(ReadError::Stopped)?;
        self.queries += 1;
        self.trace.lock().unwrap().push(format!("{}:{sql}", self.label));
        self.pending = Some((self.metrics.begin(sql), crate::read_metrics::Progress::default()));
        Ok(())
    }
    fn rows(&self, rows: &[Rec]) -> ReadResult<()> {
        for row in rows {
            let bytes = row.value_bytes();
            self.admission.charge(bytes).map_err(ReadError::Stopped)?;
            let (_, progress) = self.pending.as_ref().unwrap();
            progress.row_arrived();
            progress.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        Ok(())
    }
    fn end(&mut self, failed: bool, unconfirmed: bool) {
        if let Some((id, progress)) = self.pending.take() {
            self.metrics.finish(
                id.as_deref(),
                Duration::ZERO,
                &progress,
                &culprit_read::ReadTaskOutcome { failed, unconfirmed, ..Default::default() },
            );
        }
    }
}
#[async_trait::async_trait]
impl SqlServerSession for ScriptedSession {
    fn observe_session_work(&mut self, observation: session_work::Observation) {
        self.work.observe(observation);
    }
    fn measured_loads(&mut self, loads: culprit_protocol::read_metrics::ReadLoads) {
        self.metrics.measured_loads(loads);
    }

    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.io.declared_use()
    }
    fn when_busy(&self) -> culprit_protocol::recipes::WhenBusy {
        self.io.when_busy()
    }
    fn engine(&self) -> culprit_model::Engine {
        self.io.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.begin(sql)?;
        let result = self.io.query(sql, parameters, limit).await;
        let result = result.and_then(|rows| {
            self.rows(&rows)?;
            Ok(rows)
        });
        self.end(result.is_err(), false);
        result
    }
    fn queries(&self) -> u32 {
        self.queries
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(self.generation)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed.fetch_add(1, Ordering::Relaxed);
        self.trace.lock().unwrap().push(format!("{}:close", self.label));
        self.end(true, self.io.shutdown == SourceShutdown::Unconfirmed);
        let shutdown = self.io.close().await;
        self.work.close(shutdown, self.generation);
        shutdown
    }
}

#[cfg(test)]
impl ScriptedSession {
    pub(in crate::read::qualification) fn declare(&mut self, uses: culprit_protocol::recipes::ReadUse) {
        self.io = std::mem::replace(&mut self.io, FakeRead::new(vec![])).declaring(uses).going_anyway();
    }
}

impl NativeRead for ScriptedSession {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        Some(crate::SourceReadMetrics::unqualified(self.metrics.snapshot()?, self.work.snapshot()))
    }
}
#[async_trait::async_trait]
impl NativeStreamRead for ScriptedSession {
    async fn begin_stream(&mut self, sql: &str, _: Vec<Parameter>, _: usize) -> ReadResult<()> {
        self.begin(sql)
    }
    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        let batch = self.batches.pop_front().expect("one retained original native stream");
        self.rows(&batch.rows)?;
        if batch.complete {
            self.end(false, false);
        }
        Ok(batch)
    }
}
impl QualificationSession for ScriptedSession {
    fn accounting(&self) -> Option<Phase> {
        Some(Phase {
            queries: self.queries,
            client: self.metrics.snapshot()?,
            session: self.work.snapshot(),
            session_setup: ClientReadMetrics::default(),
        })
    }
    fn ready_for_transfer(&self, accounting: &Phase) -> Result<()> {
        self.admission.remaining()?;
        if self.pending.is_some() || accounting.session.as_ref().is_some_and(|work| work.issue.is_some()) {
            Err(CollectionStop::CancellationUnconfirmed.error())
        } else {
            Ok(())
        }
    }
    fn into_source_phase(mut self) -> Self {
        self.trace.lock().unwrap().push(format!("{}:consumed-transfer", self.label));
        // Original query trace is retained. The caller sealed this preparation accounting before transfer.
        self.queries = 0;
        self.metrics = crate::read_metrics::Metrics::with_grammar(crate::conn::standalone_owner().grammar());
        self.work = session_work::SessionWork::default();
        self
    }
    fn session_work(&mut self) -> &mut session_work::SessionWork {
        &mut self.work
    }
}
pub(super) const PREP: &str = "2020-01-01T08:00:59Z";
const BEFORE: &str = "2020-01-01T08:01:00Z";
pub(super) const AFTER: &str = "2020-01-01T08:01:03Z";
pub(super) fn login(id: i64) -> String {
    format!("2020-01-01T05:30:00.{:03}0000", id - 68)
}
pub(super) fn authority(at: &str, id: i64, cpu: i64) -> Rec {
    let row = replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5),
        &[("observed_at", Val::Text(at.into()))],
    );
    let mut fields = row.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("collector_session_id", Val::Int(id)),
        ("collector_login_without_offset", Val::Text(login(id))),
        ("collector_cpu_ms", Val::Int(cpu)),
        ("collector_reads", Val::Int(9_007_199_254_740_993)),
        ("collector_logical_reads", Val::Int(200 + cpu)),
        ("collector_dirty_marks", Val::Int(3)),
        ("collector_memory_pages", Val::Int(32)),
    ]);
    Rec::of(&fields)
}
pub(super) fn platform() -> Rec {
    crate::instance::test_support::azure_metadata()
}
fn sampled(at: &str, cpu: i64) -> Rec {
    Rec::of(&[
        ("observed_at", Val::Text(at.into())),
        ("cpu_ms", Val::Int(cpu)),
        ("reads", Val::Int(9_007_199_254_740_993)),
        ("logical_reads", Val::Int(200 + cpu)),
        ("dirty_marks", Val::Int(3)),
        ("memory_pages", Val::Int(32)),
        ("active", Val::Bool(false)),
        ("wait_type", Val::Null),
        ("blocking_session_id", Val::Null),
        ("granted_kb", Val::Null),
        ("requested_kb", Val::Null),
        ("used_kb", Val::Null),
    ])
}
pub(crate) fn scripted_reader(
    source_replies: Vec<ReadResult<Vec<Rec>>>,
    batches: Vec<ReadBatch>,
    budget: CollectionBudget,
) -> QualificationRead<ScriptedSession> {
    let admission = Arc::new(Admission::new(budget, Default::default()).unwrap());
    let trace = Arc::new(Mutex::new(vec![]));
    let mut replies = vec![
        Ok(vec![Rec::of(&[("session_id", Val::Int(71)), ("login_time", Val::Text(login(71)))])]),
        Ok(vec![platform()]),
        Ok(vec![authority(PREP, 71, 1)]),
    ];
    replies.extend(source_replies);
    let mut source = ScriptedSession::new(FakeRead::new(replies), admission.clone(), "source", trace.clone());
    source.batches = batches.into();
    let observer = ScriptedSession::new(
        FakeRead::new(vec![
            Ok(vec![platform()]),
            Ok(vec![authority(PREP, 72, 1)]),
            Ok(vec![sampled(BEFORE, 10)]),
            Ok(vec![platform()]),
            Ok(vec![authority(AFTER, 72, 2)]),
            Ok(vec![sampled(AFTER, 20)]),
        ]),
        admission.clone(),
        "observer",
        trace,
    );
    QualificationRead::with_sessions(source, observer, admission, "fixture.invalid".into(), 1433)
}
