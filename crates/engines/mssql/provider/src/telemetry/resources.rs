//! Driver setup, accounting and shutdown for SQL Server resource history.
#[cfg(test)]
use crate::read::ReadError;
use crate::{
    conn::Pool,
    read::{NativeRead, ReadSession as Session, steps::Steps},
};
use async_trait::async_trait;
use culprit_model::{
    Result, SharedResourceKind,
    error::{ReadStep, StoppedRead},
};
#[cfg(test)]
use culprit_mssql_knowledge::resources::history::ResourceHistoryInventory;
use culprit_mssql_knowledge::resources::history::{ResourceHistoryHeader, ResourceHistoryPage, ResourceHistorySample};
pub use culprit_mssql_knowledge::resources::reads::history::capture::ResourceHistorySelection;
use culprit_mssql_knowledge::resources::reads::history::capture::{
    DatabaseScope, PoolScope, ResourceReader as ResourceRead, ResourceScope,
};
use culprit_protocol::{CollectionBudget, SourceShutdown, TelemetryStream};
#[cfg(test)]
use culprit_protocol::{CollectionStop, CollectionSubject, CollectionTarget};
use culprit_read::{NativeHistoryCapture, NativeProfileGuard};
use std::sync::Arc;
mod discovery;
pub(crate) use discovery::discover_resources;
mod managed_instance;
#[cfg(any(test, feature = "native-test-support"))]
mod readable_member;
pub(crate) use managed_instance::open as open_managed_instance;
pub use managed_instance::{ManagedInstanceCapture, ManagedInstanceSelection};
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use readable_member::readonly_history_fixture;

pub type ResourceHistoryCapture = Box<
    dyn NativeHistoryCapture<
            Header = ResourceHistoryHeader,
            Row = ResourceHistorySample,
            Completion = bool,
            Work = crate::SourceReadMetrics,
        >,
>;

pub(crate) fn open(
    pool: Arc<Pool>,
    selection: ResourceHistorySelection,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<ResourceHistoryCapture> {
    let budget = selection.budget();
    let limit = culprit_mssql_knowledge::capture_recipes::limits::RESOURCE_HISTORY;
    let bounded = crate::capture_budgets::bind(limit, budget);
    let session = Session::bounded_collection(pool, budget, bounded, profile)?;
    if selection.is_database() {
        Ok(Box::new(ResourceReader::new(session, selection, DatabaseScope::new(host, port))))
    } else {
        Ok(Box::new(ResourceReader::new(session, selection, PoolScope)))
    }
}

struct ResourceReader<R, S: ResourceScope> {
    read: ResourceRead<R, S>,
    steps: Steps,
}
impl<R: NativeRead, S: ResourceScope> ResourceReader<R, S> {
    fn new(session: R, selection: ResourceHistorySelection, scope: S) -> Self {
        Self { read: ResourceRead::new(session, selection, scope), steps: Steps::default() }
    }
}
#[async_trait]
impl<R: NativeRead, S: ResourceScope> NativeHistoryCapture for ResourceReader<R, S> {
    type Header = ResourceHistoryHeader;
    type Row = ResourceHistorySample;
    type Completion = bool;
    type Work = crate::SourceReadMetrics;

    async fn observe(&mut self) -> Result<ResourceHistoryHeader> {
        self.steps.begin(ReadStep::Describe);
        let header = self.read.observe().await;
        self.steps.settled(header)
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.read.session().source_metrics()
    }
    fn query_count(&self) -> u32 {
        self.read.session().queries()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<ResourceHistoryPage> {
        self.steps.begin(ReadStep::Page);
        let page = self.read.read_page(stream, cursor).await;
        self.steps.settled_page(page)
    }
    async fn recheck(&mut self) -> Result<bool> {
        self.steps.begin(ReadStep::Recheck);
        let verified = self.read.recheck().await;
        self.steps.settled(verified)
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(self.steps.stopped_in_streams(self.read.session().session_end()))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.steps.stop();
        self.read.close().await
    }
}
#[cfg(test)]
pub(super) mod declared;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod pool_tests;
#[cfg(test)]
mod tests;
