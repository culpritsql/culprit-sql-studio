//! One budgeted native reader for scripted row and batch replies, keeping the physical dispatch and close trace.
use super::{StreamingRead, observed::ObservedStream};
use crate::{
    read::{
        ReadError, ReadSession,
        scripted_input::{FakeRead, traced::ReadTrace},
    },
    telemetry::streamed::{LogicalCapture, LogicalReader, SnapshotPurpose},
    value::Rec,
};
use culprit_mssql_knowledge::{
    row::NativeRow,
    source_read::logical::{LogicalFocus, LogicalRead},
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::ReadBatch;
use std::sync::Arc;
pub type Reply<T> = std::result::Result<T, ReadError>;
#[derive(Default)]
pub struct StreamScript {
    pub replies: Vec<Reply<Vec<NativeRow>>>,
    pub batches: Vec<Reply<ReadBatch<NativeRow>>>,
    pub pause_batches: bool,
    pub unconfirmed_shutdown: bool,
    pub generation: Option<u64>,
    pub change_generation_at: Option<u32>,
}
impl StreamScript {
    fn into_observed(self, query_limit: Option<u32>) -> (ObservedStream, Arc<ReadTrace>) {
        let native_rows = |rows: Vec<NativeRow>| rows.into_iter().map(Rec::from_native).collect();
        let replies = self.replies.into_iter().map(|reply| reply.map(native_rows)).collect();
        let mut native = FakeRead::new(replies);
        if let Some(limit) = query_limit {
            native = native.with_query_limit(limit);
        }
        if let Some(generation) = self.generation {
            native = native.with_generation(generation);
        }
        if let Some(at) = self.change_generation_at {
            native = native.change_generation_at(at);
        }
        if self.unconfirmed_shutdown {
            native.shutdown = SourceShutdown::Unconfirmed;
        }
        let batches = self
            .batches
            .into_iter()
            .map(|batch| batch.map(|batch| ReadBatch { rows: native_rows(batch.rows), complete: batch.complete }))
            .collect();
        let io = StreamingRead { native, batches, starts: 0, pause_batches: self.pause_batches };
        let trace = Arc::new(ReadTrace::default());
        (ObservedStream { io, trace: trace.clone() }, trace)
    }

    pub(in crate::telemetry::streamed) fn reader(
        self,
        budget: &CollectionBudget,
    ) -> culprit_model::Result<(ObservedStream, Arc<ReadTrace>)> {
        let reader_budget = ReadSession::budget_after_setup(budget.clone())?;
        Ok(self.into_observed(Some(reader_budget.max_queries)))
    }

    pub fn provider(self, host: &str, port: u16) -> culprit_model::Result<(crate::MssqlProvider, Arc<ReadTrace>)> {
        let (io, trace) = self.into_observed(None);
        Ok((crate::read::scripted::with_stream_reader(host, port, io)?, trace))
    }

    pub fn hyperscale(
        self,
        budget: &CollectionBudget,
        focus: Option<LogicalFocus>,
    ) -> culprit_model::Result<(LogicalCapture, Arc<ReadTrace>)> {
        let budget = crate::telemetry::hyperscale_log_components::bounded_budget(budget);
        let (io, trace) = self.reader(&budget)?;
        Ok((
            Box::new(LogicalReader::new(
                io,
                LogicalRead::HyperscaleLogComponents,
                &budget,
                focus,
                "fixture.invalid".into(),
                1433,
                SnapshotPurpose::Dataset,
            )),
            trace,
        ))
    }
}
