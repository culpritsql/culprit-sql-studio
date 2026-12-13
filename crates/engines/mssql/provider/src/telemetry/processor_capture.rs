use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::resources::{
    processor_capture::{ProcessorFrame, ProcessorRead},
    reads::processors::capture::Capture,
};
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionSubject;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type ProcessorCapture = Box<dyn NativeFrozenCapture<Frame = ProcessorFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    point: ProcessorRead,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
) -> Result<ProcessorCapture> {
    let budget = point.budget(budget);
    from_reader(ReadSession::collection(pool, budget.clone())?, point, subject, budget)
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: ProcessorRead,
    subject: &CollectionSubject,
    budget: CollectionBudget,
) -> Result<ProcessorCapture> {
    let declaration = Capture::new(point, subject, budget.max_snapshot_rows)?;
    Ok(Box::new(FrozenReader::bind(io, declaration)))
}
#[cfg(test)]
pub(super) mod fixtures {
    use super::*;
    use crate::resources::test_support::{FakeRead, traced::ReadTrace};

    pub(in crate::telemetry) fn capture(
        io: FakeRead,
        point: ProcessorRead,
        subject: &CollectionSubject,
        caller: &CollectionBudget,
    ) -> Result<(ProcessorCapture, Arc<ReadTrace>)> {
        let budget = point.budget(caller);
        let limit = ReadSession::budget_after_setup(budget.clone())?.max_queries;
        let (io, trace) = io.with_query_limit(limit).traced();
        Ok((from_reader(io, point, subject, budget)?, trace))
    }
}
