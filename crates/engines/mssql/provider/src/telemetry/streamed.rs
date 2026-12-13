//! Execute one native stream on one connection until its final scope check and shutdown.
pub(in crate::telemetry) mod cache;
pub(in crate::telemetry) mod catalog;
mod runner;
#[cfg(any(test, feature = "native-test-support"))]
use crate::read::{NativeRead, NativeStreamRead, Parameter, ReadError};
use crate::{
    conn::Pool,
    read::{ReadSession, invalid_data, qualification::QualificationRead},
};
pub use catalog::bounded_budget as catalog_budget;
use culprit_model::Result;
use culprit_mssql_knowledge::source_read::logical::{
    LogicalFocus, LogicalHeader, LogicalRead, LogicalRow,
    capture::{LogicalCapture as LogicalDeclaration, SnapshotPurpose},
};
use culprit_protocol::CollectionBudget;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_protocol::{CollectionStop, SourceShutdown};
use culprit_read::{NativePagedCapture, NativeProfileGuard};
use runner::StreamReader;
use std::{convert::Infallible, sync::Arc};
pub type LogicalCapture = Box<
    dyn NativePagedCapture<
            Header = LogicalHeader,
            Row = LogicalRow,
            Settings = Infallible,
            Work = crate::SourceReadMetrics,
        >,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    read: LogicalRead,
    budget: &CollectionBudget,
    focus: Option<LogicalFocus>,
    profile: Option<NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<LogicalCapture> {
    if profile.is_some() && bounded_budget(read, budget) != *budget {
        return Err(invalid_data());
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(guard) = profile {
        io = io.with_profile(guard);
    }
    Ok(Box::new(LogicalReader::new(io, read, budget, focus, host, port, SnapshotPurpose::Dataset)))
}
fn bounded_budget(read: LogicalRead, budget: &CollectionBudget) -> CollectionBudget {
    match read {
        LogicalRead::QueryCompilation => {
            culprit_mssql_knowledge::query_store::reads::compilation::bounded_budget(budget)
        }
        LogicalRead::HyperscaleLogComponents => super::hyperscale_log_components::bounded_budget(budget),
    }
}
pub(crate) fn measure(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    focus: Option<LogicalFocus>,
    host: String,
    port: u16,
    admit: crate::AdmitQualificationPhase,
) -> Result<LogicalCapture> {
    let io = QualificationRead::new(pool, budget.clone(), host.clone(), port, admit)?;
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
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod cache_script;
#[cfg(all(feature = "native-test-support", debug_assertions))]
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
mod tests;
