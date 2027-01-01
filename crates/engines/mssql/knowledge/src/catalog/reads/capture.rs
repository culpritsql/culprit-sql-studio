//! One catalog declaration owns the layout, visibility and native identity of its streamed rows.
use crate::{
    capture_room::CaptureRoom,
    catalog::{
        capture::CatalogHeader,
        sql::{CatalogWindow, object_numbers},
    },
    database_identity::{GovernanceProjection, acquisition::DatabaseAcquisition, azure::AzureDatabase, profile},
    dataset::LocalResourceRead,
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    reads::{DatasetRead, Listed, PagedRead, PagesOfOneOwner},
    resources::reads::admission::admit_resources,
    row::{NativeRow, RowError, decode_rows, invalid_data},
    session::{Opening, ReadError, SqlServerSession, StreamQuery, StreamTime, clock},
    sql_parameter::limit_parameter,
};
use culprit_model::{
    Engine, GrammarProfile, Result, SourceFailure, UnplacedAnswer,
    catalog::MAX_CATALOG_EXPRESSION_BYTES,
    coverage::{SourcePart, UnreadCount},
    error::{DeclaredRight, SourceRefusal},
    serialization::json_size,
};
use culprit_protocol::{CollectionBudget, NativeReadContext, SnapshotRecheck, SnapshotScope};
pub use object_list::ObjectsOf;
use object_list::{ObjectList, kept_rows};
use std::{convert::Infallible, time::Duration};
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub(crate) mod object_list;
/// What a read of the catalog asks, and what its rows say. [`CatalogCapture`] does the rest: it proves the database, looks for
/// objects that the login may not see, asks for a list in parts, and says at the end what is missing.
#[async_trait::async_trait]
pub trait CatalogRecipe: Send + Sync + 'static {
    /// What the statements depend on.
    type Layout: Send + Sync + 'static;
    type Row: serde::Serialize + Send + 'static;
    /// Whose rows they are. `None` if the server doesn't sort them, so one statement has to do.
    const LIST: Option<ObjectsOf>;
    /// Every layout that a server can have.
    fn layouts(budget: &CollectionBudget) -> Vec<Self::Layout>;
    /// What [`Self::layout`] asks.
    fn layout_sql() -> Vec<String> {
        Vec::new()
    }
    /// The one that this server has. A read with more than one has to ask.
    async fn layout<R: SqlServerSession>(_: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        let [only] = <[_; 1]>::try_from(Self::layouts(budget)).map_err(|_| invalid_data())?;
        Ok(only)
    }
    /// What it asks for about these objects.
    fn query(layout: &Self::Layout, window: CatalogWindow) -> String;
    fn decode(row: &NativeRow, layout: &Self::Layout, grammar: &GrammarProfile) -> Result<Self::Row, RowError>;
    /// Whether the row says everything that the catalog has about its object.
    fn is_whole(row: &Self::Row) -> bool;
    /// Whether the login may not see how often the object of this row was used.
    fn usage_withheld(_: &Self::Row) -> bool {
        false
    }
}

impl<R: Listed + CatalogRecipe<Row = <R as DatasetRead>::Row>> PagedRead for R {
    type Header = CatalogHeader;
    type Stream = CatalogCapture<R>;
    fn stream(opening: Opening) -> CatalogCapture<R> {
        CatalogCapture::new(R::SAVED.source, opening)
    }
    fn is_whole(row: &<R as DatasetRead>::Row) -> bool {
        <R as CatalogRecipe>::is_whole(row)
    }
}

/// Every statement that the read can send, besides those that prove its owner.
pub(crate) fn statements<R: CatalogRecipe>(budget: &CollectionBudget) -> Vec<String> {
    let layouts = R::layouts(budget);
    let windows: &[CatalogWindow] = if R::LIST.is_some() { &CatalogWindow::PARTS } else { &[CatalogWindow::All] };
    let about = |window: &CatalogWindow| layouts.iter().map(|layout| R::query(layout, *window)).collect::<Vec<_>>();
    let mut statements: Vec<_> = R::LIST.iter().map(|list| object_numbers(list.types)).collect();
    statements.extend(windows.iter().flat_map(about));
    statements.extend(R::layout_sql());
    statements
}

/// How many bytes an expression of the catalog may have.
pub(crate) fn expression_limit(budget: &CollectionBudget) -> usize {
    MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize)
}

enum Authority {
    Azure { owner: AzureDatabase, observed_from: String },
    Local(Box<DatabaseAcquisition>),
}
impl Authority {
    fn initial(&self) -> Result<NativeReadContext> {
        match self {
            Self::Azure { owner, observed_from } => owner.read_context(observed_from, observed_from),
            Self::Local(owner) => owner.owner(),
        }
    }

    /// What a copy hides about itself. Its catalog is the database's, so the rows are complete without it.
    fn unplaced(&self) -> Option<UnplacedAnswer> {
        match self {
            Self::Azure { owner, .. } => owner.unplaced(),
            Self::Local(_) => None,
        }
    }

    fn index_usage_right(&self) -> &'static [DeclaredRight] {
        match self {
            Self::Azure { .. } => crate::rights::POOL_STATE.named,
            Self::Local(_) => crate::rights::SERVER_STATE.named,
        }
    }

    async fn admit<R: SqlServerSession>(&self, reader: &mut R) -> Result<()> {
        match self {
            Self::Azure { .. } => admit_resources(reader).await.map_err(ReadError::into_error),
            Self::Local(owner) => owner.admit(reader).await,
        }
    }
}

/// How many statements the rows come from.
enum Statements {
    List(Box<ObjectList>),
    /// The rows have no order, so the next statement couldn't tell which ones the capture has.
    One(CaptureRoom),
}

struct ObservedCatalog<L> {
    authority: Authority,
    engine: Engine,
    layout: L,
    statements: Statements,
    unread_counts: Vec<UnreadCount>,
    unread_use: Option<Box<SourceRefusal>>,
}
pub struct CatalogCapture<D: CatalogRecipe> {
    source: &'static str,
    budget: CollectionBudget,
    host: String,
    port: u16,
    observed: Option<ObservedCatalog<D::Layout>>,
}
impl<D: CatalogRecipe> CatalogCapture<D> {
    pub fn new(source: &'static str, Opening { budget, host, port, .. }: Opening) -> Self {
        Self { source, budget, host, port, observed: None }
    }
    fn original(&self) -> Result<&ObservedCatalog<D::Layout>> {
        self.observed.as_ref().ok_or_else(invalid_data)
    }
}
impl<D: CatalogRecipe> PagesOfOneOwner for CatalogCapture<D> {
    fn answered_by() -> Option<LocalResourceRead> {
        Some(LocalResourceRead::Catalog)
    }
    const LOOKS_FOR_HIDDEN_OBJECTS: bool = true;
}

#[async_trait::async_trait]
impl<D: CatalogRecipe> crate::session::StreamDeclaration for CatalogCapture<D> {
    type Header = CatalogHeader;
    type Row = D::Row;
    async fn describe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CatalogHeader> {
        self.observed = None;
        if let Some(guard) = io.read_binding() {
            guard.ensure_active()?;
        }
        let profile = profile::observed_profile(io, GovernanceProjection::Identity).await?;
        let (authority, visible) = if profile.edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
            let owner = AzureDatabase::read(io, &self.host, self.port).await?;
            let (observed_from, visible) = clock(io).await?;
            (Authority::Azure { owner, observed_from }, visible)
        } else {
            let owner = DatabaseAcquisition::read_catalog(io, &self.host, self.port, profile.edition).await?;
            (Authority::Local(Box::new(owner)), clock(io).await?.1)
        };
        if !visible {
            return Err(crate::catalog::visibility::unavailable());
        }
        let context = authority.initial()?;
        if let Some(guard) = io.read_binding() {
            guard.bind_server(&context, authority.unplaced().as_ref(), io.connection_generation())?;
        }
        authority.admit(io).await?;
        let layout = D::layout(io, &self.budget).await?;
        let statements = match D::LIST {
            Some(objects) => {
                Statements::List(Box::new(ObjectList::new(objects, D::layout_sql().len() as u32, &self.budget)))
            }
            None => Statements::One(CaptureRoom::new(kept_rows(&self.budget), &self.budget)),
        };
        self.observed = Some(ObservedCatalog {
            authority,
            engine: io.engine(),
            layout,
            statements,
            unread_counts: Vec::new(),
            unread_use: None,
        });
        Ok(CatalogHeader { target: context.target, partition: context.partition, observed_from: context.observed_from })
    }

    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>> {
        let original = self.original()?;
        if let Some(guard) = io.read_binding() {
            guard.check_connection(io.connection_generation())?;
        }
        original.authority.admit(io).await?;
        let about = |window| D::query(&original.layout, window);
        Ok(Some(match &original.statements {
            Statements::List(list) => list.statement(about)?,
            Statements::One(room) => {
                let row_limit = room.rows_left() + 1;
                StreamQuery { sql: about(CatalogWindow::All), parameters: limit_parameter(row_limit)?, row_limit }
            }
        }))
    }
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<D::Row>> {
        let original = self.observed.as_mut().ok_or_else(invalid_data)?;
        if let Authority::Local(owner) = &original.authority {
            for row in rows {
                let database = crate::row::code::<u32>(row, "database_id")?;
                owner.require_database_id(database)?;
            }
        }
        let ObservedCatalog { authority, engine, layout, statements, unread_counts, unread_use } = original;
        let mut kept = Vec::with_capacity(rows.len());
        for row in rows {
            let is_wanted = match statements {
                Statements::List(list) => list.is_catalog_row(row)?,
                Statements::One(room) => room.has_row(),
            };
            if !is_wanted {
                continue;
            }
            let decoded = decode_rows([row], unread_counts, |row| D::decode(row, layout, engine.grammar()))?;
            let mut bytes = 0;
            for row in &decoded {
                bytes += json_size(row, self.budget.total_bytes as usize).map_err(|_| invalid_data())?;
            }
            let is_kept = match statements {
                Statements::List(list) => list.keep(bytes)?,
                Statements::One(room) => room.keep(bytes)?,
            };
            if is_kept {
                if unread_use.is_none() && decoded.iter().any(D::usage_withheld) {
                    let refusal = SourceRefusal::missing_right(authority.index_usage_right());
                    *unread_use = Some(Box::new(refusal));
                }
                kept.extend(decoded);
            }
        }
        Ok(kept)
    }
    fn advance(&mut self, time: StreamTime) -> Option<Duration> {
        match &mut self.observed.as_mut()?.statements {
            Statements::List(list) => list.complete(time),
            Statements::One(_) => None,
        }
    }
    async fn recheck<S: SqlServerSession>(&self, io: &mut S) -> Result<SnapshotRecheck<Infallible>> {
        let ObservedCatalog { authority, statements, unread_counts, unread_use, .. } = self.original()?;
        let part = match statements {
            Statements::List(list) => list.part(),
            Statements::One(room) => room.is_cut_short().then_some(SourcePart::FirstRows { of: None }),
        };
        let (observed_until, execution, visible, shows_usage) = match authority {
            Authority::Azure { owner, observed_from } => {
                if *owner != owner.recheck(io, &self.host, self.port).await? {
                    return Ok(SnapshotRecheck::changed());
                }
                let (at, visible) = clock(io).await?;
                let context = owner.read_context(observed_from, &at)?;
                if let Some(guard) = io.read_binding() {
                    guard.verify_server(&context, owner.unplaced().as_ref(), io.connection_generation())?;
                }
                // How often an index is used is counted by each copy for itself.
                (at, (!owner.is_writable()).then(|| Box::new(context)), visible, true)
            }
            Authority::Local(before) => {
                let after = before.recheck(io, &self.host, self.port).await?;
                let context = before.completed(&after)?;
                let visible = clock(io).await?.1;
                if let Some(guard) = io.read_binding() {
                    guard.verify_final(&context, io.connection_generation())?;
                }
                let shows_usage = before.database_wide() && after.database_wide();
                (context.observed_until.clone(), Some(Box::new(context)), visible, shows_usage)
            }
        };
        Ok(SnapshotRecheck {
            unchanged: true,
            observed_until,
            execution,
            settings_context: None,
            scopes: vec![SnapshotScope::Available {
                source: self.source.into(),
                failure: match (visible, shows_usage) {
                    (true, true) => None,
                    (false, _) => Some(SourceFailure::missing(crate::rights::DEFINITION.named)),
                    (true, false) => Some(SourceFailure::missing(authority.index_usage_right())),
                },
                unread_counts: unread_counts.clone(),
                part,
                unread_texts: None,
                unread_use: unread_use.clone(),
                other_members: None,
                unproven_right: None,
                unplaced: None,
                hidden_start: None,
                server_started_at: None,
            }],
        })
    }
}

#[cfg(test)]
mod tests;
