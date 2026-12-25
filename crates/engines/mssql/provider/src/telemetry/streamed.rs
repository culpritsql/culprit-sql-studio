//! Open a declared stream on one session, which it keeps until its final scope check and shutdown.
mod runner;
mod steps;
#[cfg(any(test, feature = "native-test-support"))]
use crate::read::{NativeRead, Parameter, ReadError};
use crate::{
    conn::Pool,
    read::{NativeStreamRead, ReadSession, qualification::QualificationRead},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{
    capture_recipes::CaptureRead,
    session::{Opening, StreamDeclaration, StreamHolder, StreamRequest},
    source_read::logical::{
        LogicalFocus, LogicalRead,
        capture::{LogicalCapture as LogicalDeclaration, LogicalRequest, SnapshotPurpose},
    },
};
use culprit_protocol::CollectionBudget;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::{CollectionStop, SourceShutdown};
use culprit_read::{NativePagedCapture, NativeProfileGuard};
use runner::StreamReader;
use std::{convert::Infallible, sync::Arc};

type Stream<Header, Row> =
    Box<dyn NativePagedCapture<Header = Header, Row = Row, Settings = Infallible, Work = crate::SourceReadMetrics>>;
pub type StreamedCapture<D> = Stream<<D as StreamRequest>::Header, <D as StreamRequest>::Row>;
pub type LogicalCapture = StreamedCapture<LogicalRequest>;

/// The row says what the read may spend of the budget that the caller allows.
pub(crate) fn open<D: StreamRequest>(
    pool: Arc<Pool>,
    read: &CaptureRead,
    request: D,
    requested: Opening,
    guard: Option<NativeProfileGuard>,
) -> Result<StreamedCapture<D>>
where
    D::Header: 'static,
    D::Row: 'static,
{
    let budget = crate::capture_budgets::bind(read.limit, &requested.budget);
    let io = ReadSession::bounded_collection(pool, &requested.budget, budget.clone(), guard)?;
    Ok(request.declare(Opening { budget, ..requested }, OnSession(io)))
}

pub(super) struct OnSession<R>(pub(super) R);
impl<R: NativeStreamRead + 'static, Header: Send + Sync + 'static, Row: Send + 'static> StreamHolder<Header, Row>
    for OnSession<R>
{
    type Held = Stream<Header, Row>;
    fn hold(self, stream: impl StreamDeclaration<Header = Header, Row = Row> + 'static) -> Self::Held {
        Box::new(StreamReader::bind(self.0, stream))
    }
}

pub(crate) fn measure(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    focus: Option<LogicalFocus>,
    host: String,
    port: u16,
) -> Result<LogicalCapture> {
    let io = QualificationRead::new(pool, budget.clone(), host.clone(), port)?;
    Ok(Box::new(LogicalReader::new(
        io,
        LogicalRead::QueryCompilation,
        budget,
        focus,
        host,
        port,
        SnapshotPurpose::NativeCostMeasurement,
    )))
}

type LogicalReader<R> = StreamReader<R, LogicalDeclaration>;
impl<R> StreamReader<R, LogicalDeclaration> {
    fn new(
        io: R,
        read: LogicalRead,
        budget: &CollectionBudget,
        focus: Option<LogicalFocus>,
        host: String,
        port: u16,
        purpose: SnapshotPurpose,
    ) -> Self {
        Self::bind(io, LogicalDeclaration::new(read, budget, focus, host, port, purpose))
    }
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub mod cache_script;
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub mod catalog_script;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use fixture_stream::script::{Reply as StreamReply, StreamScript};
#[cfg(any(test, feature = "native-test-support"))]
mod compilation_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod compilation_script;
#[cfg(any(test, feature = "native-test-support"))]
mod fixture_stream;
#[cfg(feature = "native-test-support")]
pub use compilation_fixture::{CompilationCostFixture, compilation_cost_fixture};
#[cfg(test)]
pub(super) mod tests;
