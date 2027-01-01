//! Reads of one server whose rows all come at one moment: the server proves itself, answers, and proves itself again.
//! The host asks for the proof once more before it keeps the rows.
use super::{
    Flavor, Listed,
    capture::{instance::InstanceQuery, recipes::Server, resources::unsupported},
    native::{
        self,
        instance::{self, Identity, Platform},
        local_context,
    },
    session::{QueryRead, Rec, Value},
};
use crate::{
    facts::MysqlFact,
    frozen_capture::{FrozenCapture, InstanceCapture},
    instance as sent, invalid,
    read_request::checked,
};
use culprit_model::{
    Error, ObservationBounds, Result, SharedResourceIdentity, SourceFailure, StateSourceCoverage, coverage::SourcePart,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, StateSnapshotDescription, declared_reads::ReadRow,
    saved_scan::ObservedFact,
};
use std::{collections::BTreeSet, future::Future, marker::PhantomData};

pub trait PointRead: Listed {
    /// What has to stay the same while the rows come. [`Identity`] is enough if the read only needs its server.
    type Proof: Proof;
    /// Which of the two products have such rows.
    const PRODUCTS: &'static [Flavor];
    /// Why this server of these products can't have such rows. A host only learns about the read if it can.
    fn require(platform: &Platform) -> Result<()>;
    /// Sends the statements.
    fn rows(
        reader: &mut impl QueryRead,
        proof: &Self::Proof,
        limit: usize,
    ) -> impl Future<Output = Result<Found<Self::Row>>> + Send;
    /// Whether the row comes from this server and this time, as far as the row itself says that.
    fn belongs(row: &Self::Row, server: &SharedResourceIdentity, during: &ObservationBounds) -> bool;
}

/// Which server answers, and what else its rows depend on.
pub trait Proof: PartialEq + Send + Sync + 'static {
    /// What [`Proof::read`] sends to this server.
    fn statements(server: Server<'_>) -> Vec<String>;
    /// With the time of the server. `require` refuses the ones that don't have the rows, before the next statement.
    fn read(
        reader: &mut impl QueryRead,
        require: fn(&Platform) -> Result<()>,
    ) -> impl Future<Output = Result<(Self, String)>> + Send
    where
        Self: Sized;
    fn server(&self) -> &Identity;
}

impl Proof for Identity {
    fn statements(server: Server<'_>) -> Vec<String> {
        server.identity()
    }

    async fn read(reader: &mut impl QueryRead, require: fn(&Platform) -> Result<()>) -> Result<(Self, String)> {
        let platform = instance::platform(reader).await?;
        require(&platform)?;
        let sql = instance::configuration_query(platform.flavor, &platform.version).ok_or_else(unsupported)?;
        let configuration = native::one(reader, sql, vec![]).await?;
        Ok((platform.identify(reader, &configuration).await?, platform.observed_at))
    }

    fn server(&self) -> &Identity {
        self
    }
}

fn require<R: PointRead>(platform: &Platform) -> Result<()> {
    R::require(platform)?;
    R::PRODUCTS.contains(&platform.flavor).then_some(()).ok_or_else(unsupported)
}

/// What the statements found.
pub struct Found<Row> {
    pub rows: Vec<Row>,
    /// What the source has and the rows don't.
    pub part: Option<SourcePart>,
    /// The refusal of a statement that only adds something to the rows. Every other error ends the read.
    pub gap: Option<Error>,
}

/// One statement with `LIMIT ?`. If the server has more rows, the source says that these are only the first ones.
pub async fn one_statement<Row>(
    reader: &mut impl QueryRead,
    sql: &str,
    limit: usize,
    decode: impl FnMut(&Rec) -> Result<Row>,
) -> Result<Found<Row>> {
    let (rows, is_cut) = first_rows(reader, sql, limit).await?;
    let rows = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
    Ok(Found { rows, part: is_cut.then_some(SourcePart::FirstRows { of: None }), gap: None })
}

/// One more row than the limit shows that the server has others.
async fn first_rows(reader: &mut impl QueryRead, sql: &str, limit: usize) -> Result<(Vec<Rec>, bool)> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut rows = reader.read(sql, vec![Value::UInt((limit + 1) as u64)], limit + 1).await?;
    let is_cut = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, is_cut))
}

/// What a read with at most so many rows may use. The setup of the session takes seven statements, and the proof comes three
/// times.
pub fn at_most<const ROWS: u32>(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&CollectionBudget {
        max_queries: 24,
        max_snapshot_rows: ROWS,
        page_rows: ROWS,
        page_bytes: 1024 * 1024,
        total_bytes: 8 * 1024 * 1024,
        statement_timeout_ms: 2_000,
        total_timeout_ms: 10_000,
        ..CollectionBudget::default()
    })
}

/// The rows between two equal proofs. A scan asks for them too.
pub(crate) struct Captured<R: PointRead> {
    pub proof: R::Proof,
    pub frame: RowsFrame<R::Row>,
    pub gap: Option<Error>,
}

/// `expected` is the server that a request names. A scan asks the one that it is connected to.
pub(crate) async fn capture<R: PointRead>(
    reader: &mut impl QueryRead,
    limit: usize,
    expected: Option<&SharedResourceIdentity>,
) -> Result<Captured<R>> {
    let (proof, observed_from) = R::Proof::read(reader, require::<R>).await?;
    if expected.is_some_and(|expected| *expected != proof.server().resource) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let most = (R::RECIPE.limit)(&CollectionBudget::upper_limits()).max_snapshot_rows as usize;
    let Found { rows, part, gap } = R::rows(reader, &proof, most.min(limit)).await?;
    let (after, observed_until) = R::Proof::read(reader, require::<R>).await?;
    if after != proof || ObservationBounds::new(&observed_from, &observed_until).is_none() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let coverage = StateSourceCoverage::collected(R::SAVED.source.to_owned(), rows.len() as u32)
        .with_part(part)
        .with_failure(gap.as_ref().map(|error| SourceFailure::of(error, R::RECIPE.rights)));
    let server = proof.server();
    let owner = InstanceCapture {
        member: server.resource.clone(),
        process_epoch: local_context::process_epoch(server.started_second),
        observed_from,
        observed_until,
    };
    let frame = RowsFrame { owner, coverage, rows };
    frame.is_whole::<R>().then_some(()).ok_or_else(invalid)?;
    Ok(Captured { proof, frame, gap })
}

/// Asks a point read for all of its rows.
pub struct Point<R>(PhantomData<fn() -> R>);

impl<R: PointRead> InstanceQuery for Point<R> {
    type Context = (R::Proof, String);

    fn is_offered(platform: &Platform) -> bool {
        require::<R>(platform).is_ok()
    }

    fn row_limit(budget: &CollectionBudget) -> usize {
        budget.max_snapshot_rows as usize
    }

    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let Captured { proof, frame, .. } = capture::<R>(reader, limit, Some(expected)).await?;
        let until = frame.owner.observed_until.clone();
        Ok((FrozenCapture::Rows(Box::new(R::freeze(frame))), (proof, until)))
    }

    async fn verify(reader: &mut impl QueryRead, (before, until): &Self::Context) -> Result<bool> {
        let (after, at) = R::Proof::read(reader, require::<R>).await?;
        Ok(*before == after && ObservationBounds::new(until, &at).is_some())
    }
}

/// The rows of one server and what is known about how they came.
pub struct RowsFrame<Row> {
    pub owner: InstanceCapture,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<Row>,
}

impl<Row: ReadRow> RowsFrame<Row> {
    /// Each row at its place in a scan, if a check looks at them as they are.
    pub(crate) fn observed<R: PointRead<Row = Row>, Observed, Read, Focus>(
        self,
    ) -> Result<Vec<ObservedFact<MysqlFact<Observed, Read, Focus>>>> {
        let rows = const { checked(R::READ_BY, R::SOURCES) }.ok_or_else(invalid)?;
        self.rows.into_iter().map(|row| rows.observed(R::into_fact(row)).ok_or_else(invalid)).collect()
    }

    /// Each row is there once, and the read could have left it.
    pub(crate) fn is_whole<R: PointRead<Row = Row>>(&self) -> bool {
        let Self { owner: InstanceCapture { member, observed_from, observed_until, .. }, coverage, rows } = self;
        let Some(during) = ObservationBounds::new(observed_from, observed_until) else { return false };
        let mut keys = BTreeSet::new();
        coverage.source == R::SAVED.source
            && coverage.records as usize == rows.len()
            && is_server_of::<R>(member)
            && rows
                .iter()
                .all(|row| is_from::<R>(row, member, &during) && ReadRow::key(row).is_ok_and(|key| keys.insert(key)))
    }
}

fn is_server_of<R: PointRead>(server: &SharedResourceIdentity) -> bool {
    R::PRODUCTS.iter().any(|product| sent::identifies(*product, server))
}

fn is_from<R: PointRead>(row: &R::Row, server: &SharedResourceIdentity, during: &ObservationBounds) -> bool {
    row.is_valid() && R::belongs(row, server, during)
}

/// The same for one row of a saved capture. The server has proven itself to the read that saved it.
pub(super) fn keeps<R: PointRead, D>(
    row: &R::Row,
    target: &CollectionTarget,
    snapshot: &StateSnapshotDescription<D>,
) -> bool {
    let (CollectionTarget::Shared(server), [coverage]) = (target, snapshot.sources.as_slice()) else { return false };
    sent::is_instance(server)
        && coverage.source == R::SAVED.source
        && coverage.admits_row()
        && snapshot.observation_bounds().is_some_and(|during| is_from::<R>(row, server, &during))
}
