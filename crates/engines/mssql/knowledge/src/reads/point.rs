//! Reads whose rows all come at one point: the owner proves itself, answers, and proves itself again.
use super::{Asked, Listed, WithoutRights};
use crate::{
    activity::profile::ActivityBinding,
    dataset::{DatasetFacts, LocalResourceRead},
    rights,
    row::{NativeRow, RowError, decode_rows},
    session::{FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, bounded_rows, source_failure},
    sql_parameter::limit_parameter,
    subject::{
        DatabaseAuthority, Identity, is_shared,
        observation::{DatabaseObservation, DatabasePoint, HeldSubject, ObservedDatabase, PointCapture},
    },
};
use culprit_model::{
    Error, ErrorCode, Result, SourceFailure, SourceState, StateSourceCoverage,
    coverage::{UnreadCount, UnreadLog},
    time::ObservationWindow,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition, recipes::RecipeSubject};
use std::marker::PhantomData;

#[async_trait::async_trait]
pub trait PointRead: Listed {
    const PROOF: Proof;
    /// Sends the statements. The server has room for them, and an error becomes a gap of the source. `None` if this
    /// server can't have such rows.
    async fn rows<S: SqlServerSession>(io: &mut S, asked: &Asked<'_>) -> Result<Option<Found<Self::Row>>>;
}

/// What proves whose rows these are.
#[derive(Clone, Copy)]
pub enum Proof {
    Database(DatabaseAuthority),
    /// The server or the elastic pool that the request names.
    Server,
}

impl Proof {
    /// Whether it proves every subject that the read names.
    pub(super) const fn covers(self, subjects: &[RecipeSubject]) -> bool {
        let mut at = 0;
        while at < subjects.len() {
            if matches!(self, Self::Database(_)) != subjects[at].is_database() {
                return false;
            }
            at += 1;
        }
        true
    }

    fn answered_by(self) -> Option<LocalResourceRead> {
        match self {
            Self::Database(DatabaseAuthority::Catalog) => Some(LocalResourceRead::Catalog),
            Self::Database(
                DatabaseAuthority::LocalDatabase
                | DatabaseAuthority::LocalDatabaseOn(_)
                | DatabaseAuthority::OnItsServer,
            ) => Some(LocalResourceRead::Measurement),
            Self::Database(DatabaseAuthority::AzureOnly(_)) | Self::Server => None,
        }
    }
}

pub(super) const fn assert_sound<R: PointRead>() {
    assert!(R::PROOF.covers(R::RECIPE.subjects), "the read has another proof than its subjects need");
    assert!(
        super::checked::of::<R>().is_none() || matches!(R::PROOF, Proof::Database(_)),
        "a scan knows its database, and no name of a whole server or pool"
    );
}

pub(super) fn answered_by<R: PointRead>() -> Option<LocalResourceRead> {
    R::PROOF.answered_by()
}

pub(super) fn facts<R: PointRead>() -> DatasetFacts {
    DatasetFacts::of_plain_rows(R::RECIPE.subjects, answered_by::<R>(), R::READ_BY)
}

/// What the statements found.
pub struct Found<Row> {
    pub rows: Vec<Row>,
    /// Counters that the server gave as something else than a count.
    pub unread_counts: Vec<UnreadCount>,
    /// A part that the server refused, while the rows are there.
    pub gap: Option<SourceFailure>,
    /// What the rows lack of a log that is too long for one read.
    pub unread_log: Option<UnreadLog>,
}

/// Rows that all came, with nothing missing.
impl<Row> From<Vec<Row>> for Found<Row> {
    fn from(rows: Vec<Row>) -> Self {
        Self { rows, unread_counts: Vec::new(), gap: None, unread_log: None }
    }
}

/// One statement with `TOP (@P1)`. Each row names its database in `database_id`.
pub async fn one_statement<S: SqlServerSession, Row>(
    io: &mut S,
    asked: &Asked<'_>,
    sql: &str,
    mut decode: impl FnMut(&NativeRow) -> Result<Row, RowError>,
) -> Result<Option<Found<Row>>> {
    let answers = bounded_rows(io, sql, limit_parameter(asked.limit + 1)?, asked.limit).await?;
    let mut unread_counts = Vec::new();
    let rows = decode_rows(&answers, &mut unread_counts, |row| {
        let database = crate::row::code::<u32>(row, "database_id")?;
        if asked.database_id().is_some_and(|expected| database != expected) {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        decode(row)
    })?;
    Ok(Some(Found { unread_counts, ..rows.into() }))
}

/// Asks a point read for all of its rows.
pub struct Point<R>(PhantomData<fn() -> R>);

impl<R> Default for Point<R> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

/// The rows of one owner and what is known about how they came.
pub struct RowsFrame<Row> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub window: ObservationWindow,
    /// What the proof of a server's database says. The other proofs don't ask.
    pub database_writable: Option<bool>,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<Row>,
}

pub struct Rows<R> {
    budget: CollectionBudget,
    approval: Option<ActivityBinding>,
    read: PhantomData<fn() -> R>,
}

impl<R: PointRead> FrozenRequest for Point<R> {
    type Capture = PointCapture<Rows<R>>;
    fn capture(self, Opening { subject, budget, host, port, approval, .. }: Opening) -> Result<Self::Capture> {
        if is_shared(&subject)? != matches!(R::PROOF, Proof::Server) {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        Ok(PointCapture::new(Rows { budget, approval, read: PhantomData }, subject, host, port))
    }
}

#[async_trait::async_trait]
impl<R: PointRead> DatabasePoint for Rows<R> {
    type Rows = (StateSourceCoverage, Vec<R::Row>);
    type Frame = RowsFrame<R::Row>;

    fn authority(&self) -> DatabaseAuthority {
        match R::PROOF {
            Proof::Database(authority) => authority,
            // Nobody can ask it about a database, because its subjects have none.
            Proof::Server => DatabaseAuthority::LocalDatabase,
        }
    }

    /// A built-in approval of a server's read holds for the releases that it was tried on. The reads of a database have
    /// never asked for the release.
    fn require_owner(&self, owner: &Identity) -> Result<()> {
        let (Proof::Server, Some(approval)) = (R::PROOF, &self.approval) else { return Ok(()) };
        let (edition, major) = owner.release();
        approval.check_release(edition, major)
    }

    async fn read<S: SqlServerSession>(&self, io: &mut S, asked: &DatabaseObservation) -> Result<Self::Rows> {
        let source = R::SAVED.source.to_owned();
        if hides_objects::<R>(asked.metadata_visible) {
            let failure = SourceFailure::missing(rights::DEFINITION.named);
            return Ok((StateSourceCoverage::unavailable(source, failure, None), Vec::new()));
        }
        let limit = (self.budget.max_snapshot_rows as usize).min(MAX_BUFFERED_FAMILY_ROWS);
        if limit == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let held = HeldSubject::new(&asked.owner, None);
        held.admit(io).await?;
        let question = Asked { budget: &self.budget, limit, owner: &asked.owner };
        let answer = R::rows(io, &question).await;
        held.confirm_after(io, &answer)?;
        match answer {
            Ok(Some(Found { rows, unread_counts, gap, unread_log })) => {
                let coverage = StateSourceCoverage::collected(source, rows.len() as u32)
                    .with_unread_counts(unread_counts)
                    .with_failure(gap)
                    .with_unread_log(unread_log);
                Ok((coverage, rows))
            }
            Ok(None) => Ok((StateSourceCoverage::not_applicable(source), Vec::new())),
            Err(error) => Ok((source_failure(source, error, R::RECIPE.rights.named)?, Vec::new())),
        }
    }

    fn frame(&self, observed: &ObservedDatabase, (mut coverage, rows): Self::Rows) -> Result<Self::Frame> {
        // Somebody took the right away while the statements ran.
        if hides_objects::<R>(observed.metadata_visible)
            && matches!(coverage.state, SourceState::Empty | SourceState::Collected)
        {
            coverage = coverage.with_failure(Some(SourceFailure::missing(rights::DEFINITION.named)));
        }
        Ok(RowsFrame {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            window: observed.window.clone(),
            database_writable: match &observed.owner {
                // Its rows belong to the database, and no server is named with them.
                Identity::Database(primary) if primary.is_writable() => None,
                owner => owner.database_writable(),
            },
            coverage: observed.owner.hides().mark(coverage),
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
