//! The held catalog session owns platform admission, the original stream, and its final owner check.
use crate::{
    conn::Pool,
    read::{NativeRead, NativeStreamRead, ReadError, ReadSession, invalid_data},
    telemetry::state,
    value::Rec,
};
use culprit_model::{DatabaseIdentity, ErrorCode, Result};
use culprit_mssql_knowledge::catalog::capture::{CatalogHeader, CatalogRead, CatalogRow};
use culprit_mssql_knowledge::database_identity::acquisition::DatabaseAcquisition;
use culprit_mssql_knowledge::database_identity::profile;
use culprit_protocol::{CollectionBudget, CollectionStop, SourcePartition, SourceShutdown};
use culprit_protocol::{SnapshotRecheck, SnapshotScope};
use culprit_read::{NativePagedCapture, ReadBatch};
use std::{convert::Infallible, sync::Arc};

const CATALOG_READER_QUERIES: u32 = 12;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(CATALOG_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES),
        ..requested.clone()
    }
}

#[async_trait::async_trait]
pub(in crate::telemetry) trait CatalogRecipe: Send + Sync {
    type Layout: Send + Sync;
    const READ: CatalogRead;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout>;
    fn query(&self, layout: &Self::Layout) -> String;
    fn decode(&self, row: &Rec, layout: &Self::Layout) -> Result<CatalogRow>;
}

enum Authority {
    Azure { database: DatabaseIdentity, physical: String },
    Local(Box<DatabaseAcquisition>),
}
impl Authority {
    async fn admit<R: NativeRead>(&self, reader: &mut R) -> Result<()> {
        match self {
            Self::Azure { .. } => crate::resources::admit_resources(reader).await.map_err(ReadError::into_error),
            Self::Local(owner) => owner.admit(reader).await,
        }
    }
}

pub(in crate::telemetry) struct CatalogReader<D: CatalogRecipe, R> {
    recipe: D,
    pub(in crate::telemetry) io: R,
    budget: CollectionBudget,
    host: String,
    port: u16,
    authority: Option<Authority>,
    layout: Option<D::Layout>,
}
impl<D: CatalogRecipe, R> CatalogReader<D, R> {
    pub(in crate::telemetry) fn new(recipe: D, io: R, budget: CollectionBudget, host: String, port: u16) -> Self {
        Self { recipe, io, budget, host, port, authority: None, layout: None }
    }
    fn needs_visibility(&self) -> bool {
        D::READ != CatalogRead::IndexOperations
    }
}

#[async_trait::async_trait]
impl<D: CatalogRecipe, R: NativeStreamRead> NativePagedCapture for CatalogReader<D, R> {
    type Header = CatalogHeader;
    type Row = CatalogRow;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;

    async fn describe(&mut self) -> Result<CatalogHeader> {
        let profile = profile::observed_profile(
            &mut self.io,
            culprit_mssql_knowledge::database_identity::GovernanceProjection::Identity,
        )
        .await?;
        let (authority, target, partition, observed_from, visible) = if profile.edition
            == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE
        {
            let (database, physical) = profile::identity(&mut self.io, &self.host, self.port).await?;
            let (at, visible) = state::clock(&mut self.io).await?;
            (
                Authority::Azure { database: database.clone(), physical },
                database.into(),
                SourcePartition::Target,
                at,
                visible,
            )
        } else {
            let owner = DatabaseAcquisition::read_catalog(&mut self.io, &self.host, self.port, profile.edition).await?;
            let context = owner.owner()?;
            let visible = !self.needs_visibility() || state::clock(&mut self.io).await?.1;
            (Authority::Local(Box::new(owner)), context.target, context.partition, context.observed_from, visible)
        };
        if self.needs_visibility() && !visible {
            return Err(culprit_mssql_knowledge::catalog::visibility::unavailable());
        }
        authority.admit(&mut self.io).await?;
        self.authority = Some(authority);
        self.layout = Some(self.recipe.layout(&mut self.io, &self.budget).await?);
        Ok(CatalogHeader { read: D::READ, target, partition, observed_from })
    }
    async fn begin(&mut self) -> Result<()> {
        let layout = self.layout.as_ref().ok_or_else(invalid_data)?;
        self.authority.as_ref().ok_or_else(invalid_data)?.admit(&mut self.io).await?;
        let limit = self.budget.max_snapshot_rows as usize + 1;
        self.io
            .begin_stream(&self.recipe.query(layout), super::limit_parameter(limit)?, limit)
            .await
            .map_err(ReadError::into_error)
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<CatalogRow>> {
        let batch = self.io.next_batch().await.map_err(ReadError::into_error)?;
        let layout = self.layout.as_ref().ok_or_else(invalid_data)?;
        let authority = self.authority.as_ref().ok_or_else(invalid_data)?;
        if let Authority::Local(owner) = authority {
            for row in &batch.rows {
                let database = u32::try_from(crate::read::integer(row, "database_id")?).map_err(|_| invalid_data())?;
                owner.require_database_id(database)?;
            }
        }
        let rows = batch.rows.iter().map(|row| self.recipe.decode(row, layout)).collect::<Result<_>>()?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        let (observed_until, execution, complete, visible) = match self.authority.as_ref().ok_or_else(invalid_data)? {
            Authority::Azure { database, physical } => {
                let current = profile::identity(&mut self.io, &self.host, self.port).await?;
                if database != &current.0 || physical != &current.1 {
                    return Ok(SnapshotRecheck {
                        unchanged: false,
                        observed_until: String::new(),
                        execution: None,
                        settings_context: None,
                        scopes: vec![],
                    });
                }
                let (at, visible) = state::clock(&mut self.io).await?;
                let complete = !self.needs_visibility() || visible;
                (at, None, complete, complete)
            }
            Authority::Local(before) => {
                let after = before.recheck(&mut self.io, &self.host, self.port).await?;
                let context = before.completed(&after)?;
                let initial = before.owner()?;
                if initial.target != context.target || initial.partition != context.partition {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let visible = !self.needs_visibility() || state::clock(&mut self.io).await?.1;
                (
                    context.observed_until.clone(),
                    Some(Box::new(context)),
                    before.database_wide() && after.database_wide() && visible,
                    visible,
                )
            }
        };
        Ok(SnapshotRecheck {
            unchanged: true,
            observed_until,
            execution,
            settings_context: None,
            scopes: vec![SnapshotScope::Available {
                source: D::READ.source().into(),
                complete,
                error_code: (!visible).then_some(ErrorCode::PermissionDenied),
            }],
        })
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
pub type CatalogCapture = Box<
    dyn NativePagedCapture<
            Header = CatalogHeader,
            Row = CatalogRow,
            Settings = Infallible,
            Work = crate::SourceReadMetrics,
        >,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    read: CatalogRead,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<CatalogCapture> {
    let budget = bounded_budget(budget);
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(from_reader(io, read, budget, host, port))
}
pub(super) fn from_reader(
    io: impl NativeStreamRead + 'static,
    read: CatalogRead,
    budget: CollectionBudget,
    host: String,
    port: u16,
) -> CatalogCapture {
    use crate::telemetry::*;
    macro_rules! reader {
        ($recipe:expr) => {
            Box::new(CatalogReader::new($recipe, io, budget, host, port))
        };
    }
    match read {
        CatalogRead::Tables => reader!(tables::Tables),
        CatalogRead::Indexes => reader!(indexes::Indexes),
        CatalogRead::IndexOperations => reader!(index_operations::IndexOperations),
        CatalogRead::Statistics => reader!(statistics::Statistics),
        CatalogRead::Columns => reader!(columns::Columns),
        CatalogRead::CheckConstraints => reader!(check_constraints::CheckConstraints),
        CatalogRead::ForeignKeys => reader!(foreign_keys::ForeignKeys),
        CatalogRead::Objects => reader!(objects::Objects),
        CatalogRead::Triggers => reader!(triggers::Triggers),
        CatalogRead::Partitions => reader!(partitions::Partitions),
    }
}
