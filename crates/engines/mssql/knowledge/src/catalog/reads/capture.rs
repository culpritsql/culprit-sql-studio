//! One catalog declaration owns the layout, visibility and native identity of its streamed rows.
use crate::{
    catalog::capture::{CatalogHeader, CatalogRead, CatalogRow},
    database_identity::{GovernanceProjection, acquisition::DatabaseAcquisition, profile},
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    resources::reads::admission::admit_resources,
    row::{NativeRow, integer, invalid_data},
    session::{ReadError, SqlServerSession, StreamQuery, clock},
    sql_parameter::limit_parameter,
};
use culprit_model::{DatabaseIdentity, ErrorCode, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotScope, SourcePartition};
use std::convert::Infallible;
pub mod check_constraints;
pub mod columns;
pub mod foreign_keys;
pub mod index_operations;
pub mod indexes;
pub mod objects;
pub mod partitions;
pub mod statistics;
pub mod tables;
pub mod triggers;
#[async_trait::async_trait]
pub trait CatalogRecipe: Send + Sync {
    type Layout: Send + Sync;
    const READ: CatalogRead;
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout>;
    fn query(&self, layout: &Self::Layout) -> String;
    fn decode(&self, row: &NativeRow, layout: &Self::Layout) -> Result<CatalogRow>;
}

enum Authority {
    Azure { database: DatabaseIdentity, physical: String },
    Local(Box<DatabaseAcquisition>),
}
impl Authority {
    async fn admit<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        match self {
            Self::Azure { .. } => admit_resources(reader).await.map_err(ReadError::into_error),
            Self::Local(owner) => owner.admit(reader).await,
        }
    }
}

struct ObservedCatalog<L> {
    authority: Authority,
    layout: L,
}
pub struct CatalogCapture<D: CatalogRecipe> {
    recipe: D,
    budget: CollectionBudget,
    host: String,
    port: u16,
    observed: Option<ObservedCatalog<D::Layout>>,
}
impl<D: CatalogRecipe> CatalogCapture<D> {
    pub fn new(recipe: D, budget: CollectionBudget, host: String, port: u16) -> Self {
        Self { recipe, budget, host, port, observed: None }
    }
    fn needs_visibility(&self) -> bool {
        D::READ != CatalogRead::IndexOperations
    }
    fn original(&self) -> Result<&ObservedCatalog<D::Layout>> {
        self.observed.as_ref().ok_or_else(invalid_data)
    }
    pub async fn describe(&mut self, io: &mut impl SqlServerSession) -> Result<CatalogHeader> {
        self.observed = None;
        let profile = profile::observed_profile(io, GovernanceProjection::Identity).await?;
        let (authority, target, partition, observed_from, visible) =
            if profile.edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
                let (database, physical) = profile::identity(io, &self.host, self.port).await?;
                let (at, visible) = clock(io).await?;
                (
                    Authority::Azure { database: database.clone(), physical },
                    database.into(),
                    SourcePartition::Target,
                    at,
                    visible,
                )
            } else {
                let owner = DatabaseAcquisition::read_catalog(io, &self.host, self.port, profile.edition).await?;
                let context = owner.owner()?;
                let visible = !self.needs_visibility() || clock(io).await?.1;
                (Authority::Local(Box::new(owner)), context.target, context.partition, context.observed_from, visible)
            };
        if self.needs_visibility() && !visible {
            return Err(crate::catalog::visibility::unavailable());
        }
        authority.admit(io).await?;
        let layout = self.recipe.layout(io, &self.budget).await?;
        self.observed = Some(ObservedCatalog { authority, layout });
        Ok(CatalogHeader { read: D::READ, target, partition, observed_from })
    }

    pub async fn begin(&self, io: &mut impl SqlServerSession) -> Result<StreamQuery> {
        let original = self.original()?;
        original.authority.admit(io).await?;
        let row_limit = self.budget.max_snapshot_rows as usize + 1;
        Ok(StreamQuery { sql: self.recipe.query(&original.layout), parameters: limit_parameter(row_limit)?, row_limit })
    }
    pub fn decode(&self, rows: &[NativeRow]) -> Result<Vec<CatalogRow>> {
        let original = self.original()?;
        if let Authority::Local(owner) = &original.authority {
            for row in rows {
                let database = u32::try_from(integer(row, "database_id")?).map_err(|_| invalid_data())?;
                owner.require_database_id(database)?;
            }
        }
        rows.iter().map(|row| self.recipe.decode(row, &original.layout)).collect()
    }
    pub async fn recheck(&self, io: &mut impl SqlServerSession) -> Result<SnapshotRecheck<Infallible>> {
        let (observed_until, execution, complete, visible) = match &self.original()?.authority {
            Authority::Azure { database, physical } => {
                let current = profile::identity(io, &self.host, self.port).await?;
                if database != &current.0 || physical != &current.1 {
                    return Ok(SnapshotRecheck {
                        unchanged: false,
                        observed_until: String::new(),
                        execution: None,
                        settings_context: None,
                        scopes: vec![],
                    });
                }
                let (at, visible) = clock(io).await?;
                let complete = !self.needs_visibility() || visible;
                (at, None, complete, complete)
            }
            Authority::Local(before) => {
                let after = before.recheck(io, &self.host, self.port).await?;
                let context = before.completed(&after)?;
                let initial = before.owner()?;
                if initial.target != context.target || initial.partition != context.partition {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let visible = !self.needs_visibility() || clock(io).await?.1;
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
}
