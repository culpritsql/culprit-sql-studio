//! Reads whose rows all come at one point: the database proves itself, answers, and proves itself again.
use super::{Asked, Listed, WithoutRights};
use crate::{
    rights,
    row::{NativeRow, RowError, decode_rows, invalid_data},
    session::{FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, bounded_rows, source_failure},
    sql_parameter::limit_parameter,
    subject::{
        DatabaseAuthority, Identity,
        observation::{DatabaseObservation, DatabasePoint, ObservedDatabase, PointCapture},
    },
};
use culprit_model::{
    Result, SourceFailure, SourceState, StateSourceCoverage, coverage::UnreadCount, time::ObservationWindow,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition};
use std::marker::PhantomData;

#[async_trait::async_trait]
pub trait PointRead: Listed {
    /// What proves whose rows these are.
    const AUTHORITY: DatabaseAuthority;
    /// Sends the statements. The server has room for them, and an error becomes a gap of the source.
    async fn rows<S: SqlServerSession>(io: &mut S, asked: &Asked<'_>) -> Result<Found<Self::Row>>;
}

/// What the statements found.
pub struct Found<Row> {
    pub rows: Vec<Row>,
    /// Counters that the server gave as something else than a count.
    pub unread_counts: Vec<UnreadCount>,
    /// A part that the server refused, while the rows are there.
    pub gap: Option<SourceFailure>,
}

/// One statement with `TOP (@P1)`. Each row names its database in `database_id`.
pub async fn one_statement<S: SqlServerSession, Row>(
    io: &mut S,
    asked: &Asked<'_>,
    sql: &str,
    mut decode: impl FnMut(&NativeRow) -> Result<Row, RowError>,
) -> Result<Found<Row>> {
    let answers = bounded_rows(io, sql, limit_parameter(asked.limit + 1)?, asked.limit).await?;
    let mut unread_counts = Vec::new();
    let rows = decode_rows(&answers, &mut unread_counts, |row| {
        let database = crate::row::code::<u32>(row, "database_id")?;
        if asked.database_id.is_some_and(|expected| database != expected) {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        decode(row)
    })?;
    Ok(Found { rows, unread_counts, gap: None })
}

/// Asks a point read for all of its rows.
pub struct Point<R>(PhantomData<fn() -> R>);

impl<R> Default for Point<R> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

/// The rows of one database and what is known about how they came.
pub struct RowsFrame<Row> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub window: ObservationWindow,
    /// Whether the connected database is one of a server and not one of Azure SQL Database. Then it is writable.
    pub local: bool,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<Row>,
}

pub struct Rows<R> {
    budget: CollectionBudget,
    read: PhantomData<fn() -> R>,
}

impl<R: PointRead> FrozenRequest for Point<R> {
    type Capture = PointCapture<Rows<R>>;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Self::Capture> {
        Ok(PointCapture::new(Rows { budget, read: PhantomData }, host, port))
    }
}

#[async_trait::async_trait]
impl<R: PointRead> DatabasePoint for Rows<R> {
    type Rows = (StateSourceCoverage, Vec<R::Row>);
    type Frame = RowsFrame<R::Row>;

    fn authority(&self) -> DatabaseAuthority {
        R::AUTHORITY
    }

    async fn read<S: SqlServerSession>(&self, io: &mut S, database: &DatabaseObservation) -> Result<Self::Rows> {
        let source = R::RECIPE.source.to_owned();
        if hides_objects::<R>(database.metadata_visible) {
            let failure = SourceFailure::missing(rights::DEFINITION);
            return Ok((StateSourceCoverage::unavailable(source, failure, None), Vec::new()));
        }
        let limit = (self.budget.max_snapshot_rows as usize).min(MAX_BUFFERED_FAMILY_ROWS);
        if limit == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        database.owner.admit(io).await?;
        let database_id = match &database.owner {
            Identity::CatalogDatabase(owner) => Some(owner.database_id()),
            Identity::Database { .. } => None,
            _ => return Err(invalid_data()),
        };
        match R::rows(io, &Asked { budget: &self.budget, limit, database_id }).await {
            Ok(Found { rows, unread_counts, gap }) => {
                let coverage = StateSourceCoverage::observed(source, rows.len() as u32, gap.is_none())
                    .with_unread_counts(unread_counts)
                    .with_failure(gap);
                Ok((coverage, rows))
            }
            Err(error) => Ok((source_failure(source, error, R::RECIPE.rights)?, Vec::new())),
        }
    }

    fn frame(&self, observed: &ObservedDatabase, (mut coverage, rows): Self::Rows) -> Result<Self::Frame> {
        // Somebody took the right away while the statements ran.
        if hides_objects::<R>(observed.metadata_visible)
            && matches!(coverage.state, SourceState::Empty | SourceState::Collected)
        {
            coverage = coverage.with_failure(Some(SourceFailure::missing(rights::DEFINITION)));
            coverage.state = SourceState::Partial;
            coverage.complete_scope = false;
        }
        Ok(RowsFrame {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            window: observed.window.clone(),
            local: matches!(observed.owner, Identity::CatalogDatabase(_)),
            coverage,
            rows,
        })
    }
}

fn hides_objects<R: PointRead>(sees_definitions: bool) -> bool {
    match R::RECIPE.without_rights {
        WithoutRights::Refused => false,
        WithoutRights::ObjectsHidden => !sees_definitions,
    }
}
