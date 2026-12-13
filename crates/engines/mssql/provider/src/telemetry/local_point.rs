use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::local_point::{LocalPoint, LocalPointFrame};
use culprit_mssql_knowledge::subject::observation::PointCapture;
use culprit_protocol::CollectionBudget;
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type LocalPointCapture = Box<dyn NativeFrozenCapture<Frame = LocalPointFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    point: LocalPoint,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<LocalPointCapture> {
    let reader = ReadSession::collection(pool, point.budget(budget))?;
    Ok(from_reader(reader, point, host, port))
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: LocalPoint,
    host: String,
    port: u16,
) -> LocalPointCapture {
    Box::new(FrozenReader::bind(io, PointCapture::new(point, host, port)))
}
#[cfg(test)]
pub(super) mod fixtures {
    use super::*;
    use crate::resources::test_support::{FakeRead, traced::ReadTrace};

    pub(in crate::telemetry) fn capture(
        io: FakeRead,
        point: LocalPoint,
        budget: &CollectionBudget,
    ) -> (LocalPointCapture, Arc<ReadTrace>) {
        let (io, trace) = io.with_query_limit(point.budget(budget).max_queries).traced();
        (from_reader(io, point, "fixture.invalid".into(), 1433), trace)
    }
}
