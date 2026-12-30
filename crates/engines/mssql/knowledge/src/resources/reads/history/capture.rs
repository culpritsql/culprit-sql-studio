//! One held source owns the initial identity, inventory, paged reads and recheck.
mod pager;
mod readable_member;
use crate::resources::reads::history::{self as resources, Inventory, Window};
use crate::resources::{
    DiscoveredResource,
    history::{ResourceHistoryHeader, ResourceHistoryInventory, ResourceHistoryPage, ResourceHistorySample},
    readable_history::MssqlResourceReplicaRole,
};
use crate::{
    database_identity::profile,
    reads::DeclaredRecipe,
    resources::reads::admission::{admit_pool_resources, admit_resources},
    row::invalid_data,
    session::{ReadError, ReadResult, SqlServerSession},
    subject::Identity,
};
use async_trait::async_trait;
use culprit_model::{DatabaseIdentity, Result, SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown, TelemetryStream};
use pager::ResourcePager;
const ENCODED_ROW_ALLOWANCE: u32 = 4096;

#[async_trait]
pub trait ResourceScope: Send + Sync {
    type Context: Send + Sync + PartialEq;
    fn owner(&self, context: &Self::Context) -> Identity;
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
    async fn recheck<R: SqlServerSession>(&self, reader: &mut R, _: &Self::Context) -> Result<Self::Context> {
        self.identity(reader).await
    }

    async fn ensure_offered<R: SqlServerSession>(&self, reader: &mut R) -> Result<()>;
    async fn identity<R: SqlServerSession>(&self, reader: &mut R) -> Result<Self::Context>;
    async fn inventory<R: SqlServerSession>(&self, reader: &mut R, window: &Window) -> Result<Inventory>;
    async fn page<R: SqlServerSession>(
        &self,
        reader: &mut R,
        context: &Self::Context,
        window: &Window,
        cursor: Option<&str>,
        limit: u32,
    ) -> ReadResult<Vec<ResourceHistorySample>>;
}

pub struct DatabaseScope {
    host: String,
    port: u16,
}
impl DatabaseScope {
    pub fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }
}
pub enum DatabaseContext {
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
    fn owner(&self, context: &Self::Context) -> Identity {
        match context {
            DatabaseContext::Primary { database, physical } => {
                Identity::Database { database: database.clone(), physical: physical.clone() }
            }
            DatabaseContext::Readable(context) => Identity::LocalDatabase(context.clone()),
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
    async fn ensure_offered<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        profile::ensure_offered(reader, resources::ResourceHistory::RECIPE.editions).await
    }
    async fn identity<R: SqlServerSession>(&self, reader: &mut R) -> Result<Self::Context> {
        readable_member::identity(reader, &self.host, self.port).await
    }
    async fn recheck<R: SqlServerSession>(&self, reader: &mut R, context: &Self::Context) -> Result<Self::Context> {
        match context {
            DatabaseContext::Primary { .. } => self.identity(reader).await,
            DatabaseContext::Readable(before) => Ok(DatabaseContext::Readable(Box::new(
                readable_member::recheck(reader, before, &self.host, self.port).await?,
            ))),
        }
    }
    async fn inventory<R: SqlServerSession>(&self, reader: &mut R, window: &Window) -> Result<Inventory> {
        resources::inventory(reader, window).await
    }
    async fn page<R: SqlServerSession>(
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

pub struct PoolScope;
#[async_trait]
impl ResourceScope for PoolScope {
    type Context = resources::pool::Context;
    fn observed_inventory(&self, _: &Self::Context, inventory: &Inventory) -> Result<ResourceHistoryInventory> {
        Ok(ResourceHistoryInventory::Pool(inventory.history.clone()))
    }
    fn owner(&self, context: &Self::Context) -> Identity {
        Identity::Pool(context.clone())
    }
    /// Whoever names a pool says with that what kind of server it is. On another one the connection is wrong.
    async fn ensure_offered<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        profile::ensure_supported(reader).await
    }
    async fn identity<R: SqlServerSession>(&self, reader: &mut R) -> Result<Self::Context> {
        resources::pool::identity(reader).await?.0.pool.ok_or_else(|| CollectionStop::SourceChanged.error())
    }
    async fn inventory<R: SqlServerSession>(&self, reader: &mut R, window: &Window) -> Result<Inventory> {
        resources::pool::inventory(reader, window).await
    }
    async fn page<R: SqlServerSession>(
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
    pub fn budget(&self) -> &CollectionBudget {
        &self.budget
    }
    pub fn is_database(&self) -> bool {
        matches!(self.subject, CollectionSubject::Database)
    }

    pub fn new(
        subject: CollectionSubject,
        bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
        budget: CollectionBudget,
    ) -> Result<Self> {
        subject.validate()?;
        budget.validate()?;
        if !matches!(&subject, CollectionSubject::Database)
            && !matches!(&subject, CollectionSubject::Shared {resource} if resource.engine == crate::ID && resource.kind == SharedResourceKind::Pool)
        {
            return Err(invalid_data());
        }
        Ok(Self { subject, window: Window::new(bounds.0, bounds.1)?, budget })
    }
}

pub struct ResourceReader<R, S: ResourceScope> {
    selection: ResourceHistorySelection,
    session: R,
    scope: S,
    context: Option<S::Context>,
    coverage_stop: Option<CollectionStop>,
    inventory: Option<Inventory>,
    pager: ResourcePager,
}

impl<R: SqlServerSession, S: ResourceScope> ResourceReader<R, S> {
    pub fn new(session: R, selection: ResourceHistorySelection, scope: S) -> Self {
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

    pub fn session(&self) -> &R {
        &self.session
    }
    fn retire_observation(&mut self) {
        self.context = None;
        self.inventory = None;
        self.coverage_stop = None;
        self.pager = ResourcePager::default();
    }
    pub async fn observe(&mut self) -> Result<ResourceHistoryHeader> {
        self.retire_observation();
        if let Some(profile) = self.session.read_binding() {
            profile.ensure_active()?;
        }
        self.scope.ensure_offered(&mut self.session).await?;
        let context = self.scope.identity(&mut self.session).await?;
        let owner = self.scope.owner(&context);
        let target = owner.target();
        if !self.selection.subject.accepts(&target) {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.admit().await?;
        let inventory = self.scope.inventory(&mut self.session, &self.selection.window).await?;
        self.scope.validate_inventory(&context, &inventory)?;
        if let Some(profile) = self.session.read_binding() {
            let at = &inventory.history.observed_at;
            profile.bind_native(&owner.read_context(at, at)?, self.session.connection_generation())?;
        }
        let header = ResourceHistoryHeader { target, inventory: self.scope.observed_inventory(&context, &inventory)? };
        self.context = Some(context);
        self.coverage_stop = inventory.history.coverage_stop();
        self.inventory = Some(inventory);
        Ok(header)
    }
    async fn admit(&mut self) -> Result<()> {
        let Some(profile) = self.session.read_binding() else { return Ok(()) };
        profile.check_connection(self.session.connection_generation())?;
        if self.selection.is_database() {
            admit_resources(&mut self.session).await
        } else {
            admit_pool_resources(&mut self.session).await
        }
        .map_err(ReadError::into_error)
    }

    pub async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<ResourceHistoryPage> {
        if stream != TelemetryStream::ResourceSamples {
            return Err(invalid_data());
        }
        self.pager.check_cursor(cursor)?;
        if let Some(stop) = self.coverage_stop {
            return Ok(ResourceHistoryPage::Stopped(stop));
        }
        if self.context.is_none() {
            return Err(invalid_data());
        }
        // The initial pressure sample already covers the first page on this held connection.
        if cursor.is_some() {
            self.admit().await?;
        } else if let Some(profile) = self.session.read_binding() {
            profile.check_connection(self.session.connection_generation())?;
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
    pub async fn recheck(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(invalid_data)?;
        if let Some(profile) = self.session.read_binding() {
            profile.check_connection(self.session.connection_generation())?;
        }
        let context = self.scope.recheck(&mut self.session, before).await?;
        if before != &context {
            return Ok(false);
        }
        let current = self.scope.inventory(&mut self.session, &self.selection.window).await?;
        self.scope.validate_inventory(&context, &current)?;
        let initial = self.inventory.as_ref().ok_or_else(invalid_data)?;
        if !self.scope.same_inventory(&context, initial, &current)
            || !self.pager.complete(initial.history.expected_samples)
        {
            return Ok(false);
        }
        if let Some(profile) = self.session.read_binding() {
            let owner = self.scope.owner(before);
            let evidence = owner.read_context(&initial.history.observed_at, &current.history.observed_at)?;
            profile.verify_final(&evidence, self.session.connection_generation())?;
        }
        Ok(true)
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.retire_observation();
        self.session.close().await
    }
}

pub async fn discover<R: SqlServerSession>(
    reader: &mut R,
    kind: SharedResourceKind,
) -> Result<Option<DiscoveredResource>> {
    match kind {
        SharedResourceKind::Pool => {
            profile::ensure_supported(reader).await?;
            let (membership, observed_at) = resources::pool::identity(reader).await?;
            Ok(membership.pool.map(|pool| DiscoveredResource {
                identity: pool.identity,
                observed_at,
                engine_edition: crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
                instance_system_health_supported: None,
            }))
        }
        SharedResourceKind::Instance => {
            let (instance, observed_at) = crate::instance::read(reader).await?;
            Ok(Some(DiscoveredResource {
                engine_edition: instance.engine_edition(),
                instance_system_health_supported: Some(instance.supports_system_health()),
                identity: instance.identity,
                observed_at,
            }))
        }
        _ => Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        )),
    }
}
