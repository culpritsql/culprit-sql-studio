//! One catalog declaration owns the layout, visibility and native identity of its streamed rows.
use crate::{
    catalog::capture::{CatalogHeader, CatalogRead, CatalogRow},
    database_identity::{GovernanceProjection, acquisition::DatabaseAcquisition, profile},
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    resources::reads::admission::admit_resources,
    row::{NativeRow, RowError, decode_rows, integer, invalid_data},
    session::{Opening, ReadError, SqlServerSession, StreamHolder, StreamQuery, StreamRequest, clock},
};
use culprit_model::{DatabaseIdentity, ErrorCode, Result, coverage::UnreadCount, serialization::json_size};
use culprit_protocol::{CollectionBudget, NativeReadContext, SnapshotRecheck, SnapshotScope, SourcePartition};
use cursor::CatalogCursor;
use std::{
    convert::Infallible,
    time::{Duration, Instant},
};
pub mod check_constraints;
pub mod columns;
pub(crate) mod cursor;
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
    fn decode(&self, row: &NativeRow, layout: &Self::Layout) -> Result<CatalogRow, RowError>;
}

enum Authority {
    Azure { database: DatabaseIdentity, physical: String, observed_from: String },
    Local(Box<DatabaseAcquisition>),
}
impl Authority {
    fn initial(&self) -> Result<NativeReadContext> {
        match self {
            Self::Azure { database, observed_from, .. } => Ok(NativeReadContext {
                target: database.clone().into(),
                partition: SourcePartition::Target,
                observed_from: observed_from.clone(),
                observed_until: observed_from.clone(),
                // profile::identity only returns a primary with observed write authority.
                database_writable: Some(true),
            }),
            Self::Local(owner) => owner.owner(),
        }
    }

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
    cursor: CatalogCursor,
    unread_counts: Vec<UnreadCount>,
}
pub struct CatalogCapture<D: CatalogRecipe> {
    recipe: D,
    budget: CollectionBudget,
    host: String,
    port: u16,
    after: Option<Vec<i32>>,
    ends: Option<Instant>,
    observed: Option<ObservedCatalog<D::Layout>>,
}
impl<D: CatalogRecipe> CatalogCapture<D> {
    pub fn new(recipe: D, budget: CollectionBudget, host: String, port: u16) -> Self {
        Self { recipe, budget, host, port, after: None, ends: None, observed: None }
    }
    /// Go on behind the last row of an earlier capture.
    pub fn after(self, row: Option<Vec<i32>>) -> Self {
        Self { after: row, ..self }
    }
    fn needs_visibility(&self) -> bool {
        D::READ != CatalogRead::IndexOperations
    }
    fn original(&self) -> Result<&ObservedCatalog<D::Layout>> {
        self.observed.as_ref().ok_or_else(invalid_data)
    }
}
#[async_trait::async_trait]
impl<D: CatalogRecipe> crate::session::StreamDeclaration for CatalogCapture<D> {
    type Header = CatalogHeader;
    type Row = CatalogRow;
    async fn describe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CatalogHeader> {
        self.observed = None;
        self.ends = Some(Instant::now() + Duration::from_millis(self.budget.total_timeout_ms.into()));
        if let Some(guard) = io.read_binding() {
            guard.ensure_active()?;
        }
        let profile = profile::observed_profile(io, GovernanceProjection::Identity).await?;
        let (authority, visible) = if profile.edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
            let (database, physical) = profile::identity(io, &self.host, self.port).await?;
            let (observed_from, visible) = clock(io).await?;
            (Authority::Azure { database, physical, observed_from }, visible)
        } else {
            let owner = DatabaseAcquisition::read_catalog(io, &self.host, self.port, profile.edition).await?;
            let visible = !self.needs_visibility() || clock(io).await?.1;
            (Authority::Local(Box::new(owner)), visible)
        };
        if self.needs_visibility() && !visible {
            return Err(crate::catalog::visibility::unavailable());
        }
        let context = authority.initial()?;
        if let Some(guard) = io.read_binding() {
            guard.bind_native(&context, io.connection_generation())?;
        }
        authority.admit(io).await?;
        let layout = self.recipe.layout(io, &self.budget).await?;
        let cursor = CatalogCursor::new(D::READ, self.after.clone(), &self.budget)?;
        self.observed = Some(ObservedCatalog { authority, layout, cursor, unread_counts: Vec::new() });
        Ok(CatalogHeader {
            read: D::READ,
            target: context.target,
            partition: context.partition,
            observed_from: context.observed_from,
        })
    }

    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>> {
        let original = self.original()?;
        if let Some(guard) = io.read_binding() {
            guard.check_connection(io.connection_generation())?;
        }
        original.authority.admit(io).await?;
        original.cursor.statement(self.recipe.query(&original.layout)).map(Some)
    }
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<CatalogRow>> {
        let original = self.observed.as_mut().ok_or_else(invalid_data)?;
        if let Authority::Local(owner) = &original.authority {
            for row in rows {
                let database = crate::row::narrow::<u32>(integer(row, "database_id")?)?;
                owner.require_database_id(database)?;
            }
        }
        let ObservedCatalog { layout, cursor, unread_counts, .. } = original;
        let mut kept = Vec::with_capacity(rows.len());
        for row in rows {
            if !cursor.has_room() {
                break;
            }
            let decoded = decode_rows([row], unread_counts, |row| self.recipe.decode(row, layout))?;
            let mut bytes = 0;
            for row in &decoded {
                bytes += json_size(row, self.budget.total_bytes as usize).map_err(|_| invalid_data())?;
            }
            if cursor.keep(row, bytes)? {
                kept.extend(decoded);
            }
        }
        Ok(kept)
    }
    fn advance(&mut self, took: Duration) -> bool {
        let left = self.ends.map_or(Duration::ZERO, |ends| ends.saturating_duration_since(Instant::now()));
        self.observed.as_mut().is_some_and(|original| original.cursor.advance(took, left))
    }
    async fn recheck<S: SqlServerSession>(&self, io: &mut S) -> Result<SnapshotRecheck<Infallible>> {
        let ObservedCatalog { authority, cursor, unread_counts, .. } = self.original()?;
        let (observed_until, execution, complete, visible) = match authority {
            Authority::Azure { database, physical, .. } => {
                let current = profile::identity(io, &self.host, self.port).await?;
                if database != &current.0 || physical != &current.1 {
                    return Ok(SnapshotRecheck::changed());
                }
                let (at, visible) = clock(io).await?;
                if let Some(guard) = io.read_binding() {
                    let context = NativeReadContext { observed_until: at.clone(), ..authority.initial()? };
                    guard.verify_final(&context, io.connection_generation())?;
                }
                let complete = !self.needs_visibility() || visible;
                (at, None, complete, complete)
            }
            Authority::Local(before) => {
                let after = before.recheck(io, &self.host, self.port).await?;
                let context = before.completed(&after)?;
                let visible = !self.needs_visibility() || clock(io).await?.1;
                if let Some(guard) = io.read_binding() {
                    guard.verify_final(&context, io.connection_generation())?;
                }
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
                complete: complete && !cursor.is_cut_short(),
                error_code: (!visible).then_some(ErrorCode::PermissionDenied),
                unread_counts: unread_counts.clone(),
                part: cursor.part(),
            }],
        })
    }
}

/// A catalog from its beginning, or behind the last row of an earlier capture.
#[derive(Clone)]
pub struct CatalogRequest {
    pub read: CatalogRead,
    pub after: Option<Vec<i32>>,
}

impl StreamRequest for CatalogRequest {
    type Header = CatalogHeader;
    type Row = CatalogRow;
    fn declare<H: StreamHolder<CatalogHeader, CatalogRow>>(self, opening: Opening, holder: H) -> H::Held {
        let Opening { budget, host, port, .. } = opening;
        let Self { read, after } = self;
        macro_rules! hold {
            ($recipe:expr) => {
                holder.hold(CatalogCapture::new($recipe, budget, host, port).after(after))
            };
        }
        match read {
            CatalogRead::Tables => hold!(tables::Tables),
            CatalogRead::Indexes => hold!(indexes::Indexes),
            CatalogRead::IndexOperations => hold!(index_operations::IndexOperations),
            CatalogRead::Statistics => hold!(statistics::Statistics),
            CatalogRead::Columns => hold!(columns::Columns),
            CatalogRead::CheckConstraints => hold!(check_constraints::CheckConstraints),
            CatalogRead::ForeignKeys => hold!(foreign_keys::ForeignKeys),
            CatalogRead::Objects => hold!(objects::Objects),
            CatalogRead::Triggers => hold!(triggers::Triggers),
            CatalogRead::Partitions => hold!(partitions::Partitions),
        }
    }
}
