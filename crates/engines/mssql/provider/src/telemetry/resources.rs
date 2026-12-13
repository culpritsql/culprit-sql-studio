//! Shared resource-history lifecycle; native scopes own identity, interpretation and primary policy.
use super::resource_rows::ResourcePager;
use crate::conn::Pool;
use crate::read::{NativeRead, ReadError, ReadResult, ReadSession as Session};
use crate::resources::{self, Inventory, Window};
use async_trait::async_trait;
use culprit_model::{DatabaseIdentity, Result, SharedResourceKind};
use culprit_mssql_knowledge::database_identity::profile;
use culprit_mssql_knowledge::resources::history::{
    ResourceHistoryHeader, ResourceHistoryInventory, ResourceHistoryPage, ResourceHistorySample,
};
use culprit_mssql_knowledge::resources::readable_history::MssqlResourceReplicaRole;
use culprit_mssql_knowledge::row::invalid_data;
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, SourceShutdown, TelemetryStream,
};
use culprit_read::NativeHistoryCapture;
use std::sync::Arc;

mod discovery;
pub(crate) use discovery::discover_resources;
mod managed_instance;
mod readable_member;
pub(crate) use managed_instance::open as open_managed_instance;
pub use managed_instance::{ManagedInstanceCapture, ManagedInstanceSelection};
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use readable_member::readonly_history_fixture;

const ENCODED_ROW_ALLOWANCE: u32 = 4096;

#[async_trait]
pub(super) trait ResourceScope: Send {
    type Context: Send + Sync + PartialEq;
    fn target(&self, context: &Self::Context) -> CollectionTarget;
    fn observed_inventory(&self, context: &Self::Context, inventory: &Inventory) -> Result<ResourceHistoryInventory>;
    fn validate_inventory(&self, _: &Self::Context, _: &Inventory) -> Result<()> {
        Ok(())
    }
    fn validate_page(&self, _: &Self::Context, _: &Inventory, _: &[ResourceHistorySample]) -> Result<()> {
        Ok(())
    }
    fn same_inventory(&self, _: &Self::Context, before: &Inventory, after: &Inventory) -> bool {
        before.same_rows(after)
    }
    async fn recheck<R: NativeRead>(&self, reader: &mut R, _: &Self::Context) -> Result<Self::Context> {
        self.identity(reader).await
    }

    async fn identity<R: NativeRead>(&self, reader: &mut R) -> Result<Self::Context>;
    async fn inventory<R: NativeRead>(&self, reader: &mut R, window: &Window) -> Result<Inventory>;
    async fn page<R: NativeRead>(
        &self,
        reader: &mut R,
        context: &Self::Context,
        window: &Window,
        cursor: Option<&str>,
        limit: u32,
    ) -> ReadResult<Vec<ResourceHistorySample>>;
}

pub(super) struct DatabaseScope {
    host: String,
    port: u16,
}
pub(super) enum DatabaseContext {
    Primary { database: DatabaseIdentity, physical: String },
    Readable(Box<crate::local_source::Context>),
}
impl PartialEq for DatabaseContext {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Primary { database, physical }, Self::Primary { database: other, physical: incarnation }) => {
                database == other && physical == incarnation
            }
            (Self::Readable(before), Self::Readable(after)) => before.same_observed_source(after),
            _ => false,
        }
    }
}
#[async_trait]
impl ResourceScope for DatabaseScope {
    type Context = DatabaseContext;
    fn target(&self, context: &Self::Context) -> CollectionTarget {
        match context {
            DatabaseContext::Primary { database, .. } => database.clone().into(),
            DatabaseContext::Readable(context) => context.activity.database.clone().into(),
        }
    }
    fn observed_inventory(&self, context: &Self::Context, inventory: &Inventory) -> Result<ResourceHistoryInventory> {
        readable_member::observation(context, inventory)
    }
    fn validate_inventory(&self, context: &Self::Context, inventory: &Inventory) -> Result<()> {
        readable_member::validate_inventory(context, inventory)
    }
    fn validate_page(
        &self,
        context: &Self::Context,
        inventory: &Inventory,
        rows: &[ResourceHistorySample],
    ) -> Result<()> {
        readable_member::validate_page(context, inventory, rows)
    }
    fn same_inventory(&self, _: &Self::Context, before: &Inventory, after: &Inventory) -> bool {
        before.same_rows(after) && before.replica_role == after.replica_role
    }
    async fn identity<R: NativeRead>(&self, reader: &mut R) -> Result<Self::Context> {
        readable_member::identity(reader, &self.host, self.port).await
    }
    async fn recheck<R: NativeRead>(&self, reader: &mut R, context: &Self::Context) -> Result<Self::Context> {
        match context {
            DatabaseContext::Primary { .. } => self.identity(reader).await,
            DatabaseContext::Readable(before) => Ok(DatabaseContext::Readable(Box::new(
                readable_member::recheck(reader, before, &self.host, self.port).await?,
            ))),
        }
    }
    async fn inventory<R: NativeRead>(&self, reader: &mut R, window: &Window) -> Result<Inventory> {
        resources::inventory(reader, window).await
    }
    async fn page<R: NativeRead>(
        &self,
        reader: &mut R,
        context: &Self::Context,
        window: &Window,
        cursor: Option<&str>,
        limit: u32,
    ) -> ReadResult<Vec<ResourceHistorySample>> {
        match context {
            DatabaseContext::Primary { .. } => resources::windowed(reader, window, cursor, limit)
                .await?
                .into_iter()
                .map(|sample| {
                    if sample.replica_role != Some(MssqlResourceReplicaRole::Primary) {
                        return Err(CollectionStop::SourceChanged.error());
                    }
                    Ok(ResourceHistorySample::Database(sample))
                })
                .collect::<Result<Vec<_>>>()
                .map_err(ReadError::from),
            DatabaseContext::Readable(context) => {
                readable_member::page(reader, context, &self.host, self.port, window, cursor, limit).await
            }
        }
    }
}

pub(super) struct PoolScope;
#[async_trait]
impl ResourceScope for PoolScope {
    type Context = resources::pool::Context;
    fn observed_inventory(&self, _: &Self::Context, inventory: &Inventory) -> Result<ResourceHistoryInventory> {
        Ok(ResourceHistoryInventory::Pool(inventory.history.clone()))
    }
    fn target(&self, context: &Self::Context) -> CollectionTarget {
        CollectionTarget::Shared(context.identity.clone())
    }
    async fn identity<R: NativeRead>(&self, reader: &mut R) -> Result<Self::Context> {
        resources::pool::identity(reader).await?.0.pool.ok_or_else(|| CollectionStop::SourceChanged.error())
    }
    async fn inventory<R: NativeRead>(&self, reader: &mut R, window: &Window) -> Result<Inventory> {
        resources::pool::inventory(reader, window).await
    }
    async fn page<R: NativeRead>(
        &self,
        reader: &mut R,
        context: &Self::Context,
        window: &Window,
        cursor: Option<&str>,
        limit: u32,
    ) -> ReadResult<Vec<ResourceHistorySample>> {
        if self.identity(reader).await? != *context {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        Ok(resources::pool::windowed(reader, context, window, cursor, limit)
            .await?
            .into_iter()
            .map(ResourceHistorySample::Pool)
            .collect())
    }
}

pub struct ResourceHistorySelection {
    subject: CollectionSubject,
    window: Window,
    budget: CollectionBudget,
}

impl ResourceHistorySelection {
    pub fn new(
        subject: CollectionSubject,
        bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
        budget: CollectionBudget,
    ) -> Result<Self> {
        subject.validate()?;
        budget.validate()?;
        if !matches!(&subject, CollectionSubject::Database)
            && !matches!(&subject, CollectionSubject::Shared {resource} if resource.engine == culprit_mssql_knowledge::ID && resource.kind == SharedResourceKind::Pool)
        {
            return Err(invalid_data());
        }
        Ok(Self { subject, window: Window::new(bounds.0, bounds.1)?, budget })
    }
}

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
) -> Result<ResourceHistoryCapture> {
    let session = Session::collection(pool, selection.budget.clone())?;
    if matches!(&selection.subject, CollectionSubject::Database) {
        Ok(Box::new(ResourceReader::new(session, selection, DatabaseScope { host, port })))
    } else {
        Ok(Box::new(ResourceReader::new(session, selection, PoolScope)))
    }
}

struct ResourceReader<R, S: ResourceScope> {
    selection: ResourceHistorySelection,
    session: R,
    scope: S,
    context: Option<S::Context>,
    coverage_stop: Option<CollectionStop>,
    inventory: Option<Inventory>,
    pager: ResourcePager,
}

impl<R: NativeRead, S: ResourceScope> ResourceReader<R, S> {
    fn new(session: R, selection: ResourceHistorySelection, scope: S) -> Self {
        Self {
            selection,
            session,
            scope,
            context: None,
            coverage_stop: None,
            inventory: None,
            pager: ResourcePager::default(),
        }
    }
}

#[async_trait]
impl<R: NativeRead, S: ResourceScope + Sync> NativeHistoryCapture for ResourceReader<R, S> {
    type Header = ResourceHistoryHeader;
    type Row = ResourceHistorySample;
    type Completion = bool;
    type Work = crate::SourceReadMetrics;

    async fn observe(&mut self) -> Result<ResourceHistoryHeader> {
        profile::ensure_supported(&mut self.session).await?;
        let context = self.scope.identity(&mut self.session).await?;
        let target = self.scope.target(&context);
        if !self.selection.subject.accepts(&target) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let inventory = self.scope.inventory(&mut self.session, &self.selection.window).await?;
        self.scope.validate_inventory(&context, &inventory)?;
        let header = ResourceHistoryHeader { target, inventory: self.scope.observed_inventory(&context, &inventory)? };
        self.context = Some(context);
        self.coverage_stop = inventory.history.coverage_stop();
        self.inventory = Some(inventory);
        Ok(header)
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.session.source_metrics()
    }
    fn query_count(&self) -> u32 {
        self.session.queries()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<ResourceHistoryPage> {
        if stream != TelemetryStream::ResourceSamples {
            return Err(invalid_data());
        }
        self.pager.check_cursor(cursor)?;
        if let Some(stop) = self.coverage_stop {
            return Ok(ResourceHistoryPage::Stopped(stop));
        }
        let rows_per_page =
            self.selection.budget.page_rows.min((self.selection.budget.page_bytes / ENCODED_ROW_ALLOWANCE).max(1));
        let context = self.context.as_ref().ok_or_else(invalid_data)?;
        match self.scope.page(&mut self.session, context, &self.selection.window, cursor, rows_per_page).await {
            Ok(rows) => self
                .scope
                .validate_page(context, self.inventory.as_ref().ok_or_else(invalid_data)?, &rows)
                .and_then(|_| self.pager.accept(rows, rows_per_page)),
            Err(ReadError::Stopped(reason)) => Ok(ResourceHistoryPage::Stopped(reason)),
            Err(ReadError::Source(error)) => Err(error),
        }
    }
    async fn recheck(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(invalid_data)?;
        let context = self.scope.recheck(&mut self.session, before).await?;
        if before != &context {
            return Ok(false);
        }
        let current = self.scope.inventory(&mut self.session, &self.selection.window).await?;
        self.scope.validate_inventory(&context, &current)?;
        Ok(self.inventory.as_ref().is_some_and(|before| {
            self.scope.same_inventory(&context, before, &current)
                && self.pager.complete(before.history.expected_samples)
        }))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.session.close().await
    }
}

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod pool_tests;
#[cfg(test)]
mod tests;
