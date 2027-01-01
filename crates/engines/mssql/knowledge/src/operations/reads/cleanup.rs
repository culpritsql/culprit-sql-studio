//! Cleanup observations must retain their original authority and process through final verification.
use crate::activity::profile::ActivityBinding;
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::cleanup::capture::CleanupRead;
use crate::cleanup::capture::CleanupRow;
use crate::dataset::PlainSubject;
use crate::facts::{MssqlFact, snapshot::SnapshotSample};
use crate::local_source::Context;
use crate::local_source::Detail;
use crate::operations::reads::version_store::persistent;
use crate::operations::reads::{open_transactions, version_store};
use crate::operations::transactions::{MssqlCleanupHorizon, oldest_open_transaction};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Hidden, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
};
use crate::resources::sample::{ResourcePoint, ResourceSample};
use crate::rights;
use crate::row::invalid_data;
use crate::safety::{Admission, DeclaredSql};
use crate::session::FrozenDeclaration;
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::SqlServerSession;
use crate::sources;
use culprit_model::{
    NativeActivityIdentity, ObservationBounds, SharedResourceKind, SourceFailure, StateSourceCoverage, locate_error,
};
use culprit_model::{Result, Source};
use culprit_model::{error_detail::DeliveryProblem, resources::OpenTransaction};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, DatasetFields, RecipePurpose, SourcePartition,
    StateSnapshotDescription, captured_snapshot::OperationalSource, recipes::RecipeSubject,
    source_observation::CollectionSource,
};

/// What holds old row versions back, and how much room they take.
pub struct Cleanup;

/// The other sources still answer a login that has no role on the server.
pub(crate) const OPEN_TRANSACTIONS_IN_A_POOL: PartWithRights = PartWithRights {
    rights: rights::TRANSACTIONS,
    hides: &[
        Hidden::View("sys.dm_tran_active_transactions"),
        Hidden::View("sys.dm_tran_database_transactions"),
        Hidden::View("sys.dm_tran_session_transactions"),
        Hidden::View("sys.dm_tran_active_snapshot_database_transactions"),
    ],
    lacks: &[Lacking::RowsOf(sources::OPEN_TRANSACTIONS.name)],
};
pub(crate) const PERSISTENT_VERSIONS_IN_A_POOL: PartWithRights = PartWithRights {
    rights: rights::PERSISTENT_VERSIONS_IN_A_POOL,
    hides: &[Hidden::View("sys.dm_tran_persistent_version_store_stats")],
    lacks: &[Lacking::RowsOf(sources::PERSISTENT_VERSION_STORE.name)],
};

impl DeclaredRecipe for Cleanup {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.cleanup"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: crate::platform::CATALOG_EDITIONS,
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[OPEN_TRANSACTIONS_IN_A_POOL, PERSISTENT_VERSIONS_IN_A_POOL],
        limit: CaptureLimit::Source(bounded_budget),
        // The highest number of the measured releases, at any size.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(152),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| {
                let mut statements = statements();
                statements.push(crate::session::CLOCK.to_owned());
                Ok(statements)
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use crate::row::{NativeRow, Val, replace};
        // Open for half an hour, so it opens an incident.
        let began = ("transaction_generation", Val::Text("2020-01-01T07:30:00.1533333".into()));
        vec![vec![
            (&[open_transactions::OLDEST], vec![replace(&open_transactions::fixture::row(), &[began])]),
            (&[version_store::SQL], vec![version_store::fixture::row()]),
            (&[persistent::LAYOUT], vec![persistent::fixture::layout(3, 16, 1, 1)]),
            (&["is_accelerated_database_recovery_on AS int) AS adr"], vec![NativeRow::of(&[("adr", Val::Int(1))])]),
            (&[persistent::STATISTICS], vec![persistent::fixture::row()]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "dataset": "cleanup" },
            { "oldest_confirmed": { "session": { "id": "42" }, "transaction": { "id": "9007199254740993" } } },
        ])
    }
}

impl OwnRead for Cleanup {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Cleanup);
    const SOURCES: &'static [&'static str] =
        &[sources::OPEN_TRANSACTIONS.name, sources::VERSION_STORE.name, sources::PERSISTENT_VERSION_STORE.name];
    const READER: Reader = Reader::Cleanup;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

/// What the three families ask. The operational read of a database asks the same.
pub(crate) fn statements() -> Vec<String> {
    vec![
        open_transactions::OLDEST.to_owned(),
        version_store::SQL.to_owned(),
        persistent::LAYOUT.to_owned(),
        persistent::adr_query(),
        persistent::STATISTICS.to_owned(),
    ]
}

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    const MAX_PAGE_BYTES: u32 = 32 * 1024;
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_RECORDS),
        page_rows: requested.page_rows.min(MAX_RECORDS),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_PAGE_BYTES),
        max_pages: requested.max_pages.min(MAX_RECORDS),
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CleanupFamily {
    Horizon,
    Tempdb,
    Persistent,
}
impl CleanupFamily {
    /// The same declaration names a live read, an empty source and a retained row.
    pub fn declared(source: &str) -> Option<Self> {
        FAMILIES.into_iter().find(|family| family.source().name == source)
    }

    /// Embedders may supply their own source. A built-in read can only describe its declared family.
    pub fn accepts_source(self, source: &str) -> bool {
        Self::declared(source).is_none_or(|declared| declared == self)
    }

    pub fn explains_cleanup(self) -> bool {
        match self {
            Self::Horizon | Self::Persistent => true,
            Self::Tempdb => false,
        }
    }

    pub fn source(self) -> &'static Source {
        match self {
            Self::Horizon => &sources::OPEN_TRANSACTIONS,
            Self::Tempdb => &sources::VERSION_STORE,
            Self::Persistent => &sources::PERSISTENT_VERSION_STORE,
        }
    }
    pub async fn read(self, reader: &mut impl SqlServerSession) -> Result<Option<CleanupRow>> {
        match self {
            Self::Horizon => open_transactions::read(reader, open_transactions::Selection::AllOtherUserSessions)
                .await
                .map(|row| Some(CleanupRow::Horizon(row))),
            Self::Tempdb => version_store::read(reader).await.map(|row| Some(CleanupRow::Tempdb(row))),
            Self::Persistent => version_store::persistent::read(reader)
                .await
                .map(|row| row.map(|row| CleanupRow::Persistent(Box::new(row)))),
        }
    }
}
const FAMILIES: [CleanupFamily; 3] = [CleanupFamily::Horizon, CleanupFamily::Tempdb, CleanupFamily::Persistent];
pub const MAX_RECORDS: u32 = FAMILIES.len() as u32;
// Before/final authority use platform + process + database on this same connection. The family work
// is horizon + tempdb version-store + PVS layout/ADR/optional stats, followed by one native clock.
const AUTHORITY_QUERIES: u32 = 3;
const MAX_FAMILY_QUERIES: u32 = 1 + 1 + 3;
const SNAPSHOT_CLOCK_QUERIES: u32 = 1;
pub const MAX_READER_QUERIES: u32 = 2 * AUTHORITY_QUERIES + MAX_FAMILY_QUERIES + SNAPSHOT_CLOCK_QUERIES;

/// A single cleanup read can carry one horizon and one measurement from each
/// version store. A missing row is independent of the other sources' outcomes.
pub struct RetainedCleanup<'a> {
    horizon: Option<&'a MssqlCleanupHorizon>,
    tempdb_bytes: Option<f64>,
    persistent: bool,
}

impl<'a> RetainedCleanup<'a> {
    /// A dedicated read names the instance that answered and its epoch even if every point is missing. Of a database in
    /// Azure it can also know less, see [`Context::require_database`]. Its transactions are still
    /// those of this database at that time. A database Operational read can also carry other sources.
    pub fn from_snapshot<D>(
        target: &CollectionTarget,
        partition: &SourcePartition,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        rows: impl IntoIterator<Item = (&'a str, Option<CleanupPoint<'a>>)>,
    ) -> Result<Self> {
        let eligible = match snapshot.dataset {
            DatasetFields::Cleanup => {
                (is_known_by_its_database(target, partition)
                    || crate::dataset::IncidentFamily::Cleanup.qualify(target, partition).is_ok())
                    && snapshot.sources.iter().all(|entry| CleanupFamily::declared(&entry.source).is_some())
            }
            DatasetFields::Operational => target.engine() == crate::ID && target.database().is_some(),
            _ => false,
        };
        if !eligible {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "mssql.cleanup.source"));
        }
        let mut read = Self { horizon: None, tempdb_bytes: None, persistent: false };
        for (source, point) in rows {
            read.record(source, point)?;
        }
        Ok(read)
    }

    pub fn from_rows<Request: 'a, Source: 'a, Point: 'a, Row>(
        source: &impl CleanupSource<Row>,
        rows: impl IntoIterator<Item = &'a Row>,
    ) -> Result<Self>
    where
        Row: ResourceSample + SnapshotSample<NativeFact = MssqlFact<Request, Source, Point>> + 'a,
    {
        let (target, partition) = source.target_partition();
        let snapshot = source
            .operational_header()
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "mssql.cleanup.header"))?;
        let points = rows.into_iter().map(|row| (row.sample_identity().source.as_str(), CleanupPoint::of(row)));
        Self::from_snapshot(target, partition, snapshot, points)
    }

    fn record(&mut self, source: &str, sample: Option<CleanupPoint<'a>>) -> Result<()> {
        match (CleanupFamily::declared(source), sample) {
            (Some(CleanupFamily::Horizon), Some(CleanupPoint::Horizon(point))) if self.horizon.is_none() => {
                self.horizon = Some(point);
            }
            (Some(CleanupFamily::Tempdb), Some(CleanupPoint::Tempdb(bytes))) if self.tempdb_bytes.is_none() => {
                self.tempdb_bytes = Some(bytes);
            }
            (Some(CleanupFamily::Persistent), Some(CleanupPoint::Persistent)) if !self.persistent => {
                self.persistent = true;
            }
            (None, None) => {}
            _ => return Err(locate_error!(DeliveryProblem::Integrity.error(), "mssql.cleanup.point")),
        }
        Ok(())
    }

    pub fn oldest(&self) -> Option<OpenTransaction> {
        oldest_open_transaction(self.horizon?, self.tempdb_bytes)
    }
}

pub enum CleanupPoint<'a> {
    Horizon(&'a MssqlCleanupHorizon),
    Tempdb(f64),
    Persistent,
}

/// The capture that cleanup rows were read in.
pub trait CleanupSource<Row>: CollectionSource + OperationalSource<Row> {}

impl<Source: CollectionSource + OperationalSource<Row>, Row> CleanupSource<Row> for Source {}

impl<'a> CleanupPoint<'a> {
    /// `None` is a row of another read.
    pub fn of<Request: 'a, Source: 'a, Point: 'a, Row>(row: &'a Row) -> Option<Self>
    where
        Row: ResourceSample + SnapshotSample<NativeFact = MssqlFact<Request, Source, Point>>,
    {
        match row.native_fact() {
            Some(MssqlFact::MssqlCleanupHorizon(point)) => Some(Self::Horizon(point)),
            Some(MssqlFact::MssqlPersistentVersionStore(_)) => Some(Self::Persistent),
            _ => {
                let ResourcePoint::Gauge(sample) = row.resource_point()? else { return None };
                Self::from_gauge(&row.sample_identity(), sample)
            }
        }
    }
}

impl CleanupPoint<'_> {
    pub fn from_gauge(
        point: &culprit_protocol::ObservedSample<'_>,
        gauge: &culprit_model::native_counters::NativeCounterSample,
    ) -> Option<Self> {
        if point.source.as_str() != CleanupFamily::Tempdb.source().name
            || point.key != gauge.key
            || !point.is_plain_at(gauge.scope)
        {
            return None;
        }
        version_store::bytes(gauge).map(Self::Tempdb)
    }

    /// A positive byte count is independent database context. A matching
    /// horizon, on its own, cannot stand in for the measured gauge.
    pub fn supports(&self, transaction: &OpenTransaction) -> bool {
        match self {
            Self::Horizon(point) => {
                point.oldest_confirmed.as_ref().is_some_and(|owner| owner.session.id == transaction.session)
            }
            Self::Tempdb(bytes) => *bytes > 0.0 && transaction.held_bytes == Some(*bytes),
            Self::Persistent => false,
        }
    }
}

pub struct Capture {
    host: String,
    port: u16,
    max_rows: u32,
    profile: Option<ActivityBinding>,
    observed: Option<(Context, String)>,
}

/// What holds back version cleanup in the selected database.
#[derive(Clone, Copy)]
pub struct CleanupRequest;

impl FrozenRequest for CleanupRequest {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, approval, .. }: Opening) -> Result<Capture> {
        Ok(Capture { host, port, max_rows: budget.max_snapshot_rows, profile: approval, observed: None })
    }
}

#[async_trait::async_trait]
impl FrozenDeclaration for Capture {
    type Frame = CleanupRead;
    fn binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|approval| approval.guard().as_ref())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CleanupRead> {
        self.observed = None;
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
        }
        let context = Context::read(io, &self.host, self.port).await?;
        require_cleanup_owner(&context)?;
        if let Some(approval) = &self.profile {
            approval.check_release(context.activity.edition, context.activity.major)?;
            approval.guard().bind_server(
                &context.sessions_read(&context.activity.at)?,
                context.unplaced().as_ref(),
                context.connection_generation(),
            )?;
        }
        let mut records = Vec::new();
        let mut sources = Vec::new();
        for family in FAMILIES {
            self.check_lifetime(io)?;
            if records.len() >= self.max_rows as usize {
                return Err(CollectionStop::RowLimit.error());
            }
            let source = family.source().name.to_owned();
            let coverage = match family.read(io).await {
                Ok(Some(row)) => {
                    let sees_everybody = row.is_of_everybody(context.database_wide);
                    let coverage = StateSourceCoverage::collected(source, 1)
                        .with_part(row.part())
                        .with_failure((!sees_everybody).then(|| SourceFailure::missing(family.source().needs)));
                    records.push(row);
                    coverage
                }
                Ok(None) => StateSourceCoverage::not_applicable(source),
                Err(error) => crate::session::source_failure(source, error, family.source().needs)?,
            };
            sources.push(coverage);
        }
        let (until, _) = crate::session::clock(io).await?;
        if ObservationBounds::new(&context.activity.at, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let saved = context.sessions_read(&until)?;
        let hidden = context.hides(&context, &sessions(&records), &saved.partition)?;
        let sources = sources.into_iter().map(|source| hidden.mark(source)).collect();
        let read = CleanupRead { context: saved, sources, observations: records };
        self.observed = Some((context, until));
        Ok(read)
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
            approval.guard().check_connection(io.connection_generation())?;
        }
        let (original, until) = self.observed.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(io, &self.host, self.port).await?;
        if require_cleanup_owner(&after).is_err() {
            return Ok(false);
        }
        if original.database_wide != after.database_wide
            || !original.same_server_for_database(&after)
            || ObservationBounds::new(until, &after.activity.at).is_none()
        {
            return Ok(false);
        }
        if let Some(profile) = &self.profile {
            profile.guard().verify_server(
                &original.sessions_read(&after.activity.at)?,
                after.unplaced().as_ref(),
                after.connection_generation(),
            )?;
        }
        Ok(true)
    }
}
/// The sessions that have the oldest transactions open.
pub(super) fn sessions<'a>(rows: impl IntoIterator<Item = &'a CleanupRow>) -> Vec<&'a NativeActivityIdentity> {
    let horizons =
        rows.into_iter().filter_map(|row| if let CleanupRow::Horizon(horizon) = row { Some(horizon) } else { None });
    let holders = horizons.flat_map(|horizon| [&horizon.oldest_confirmed, &horizon.oldest_unattributed_versioning]);
    holders.flatten().map(|holder| &holder.session).collect()
}

/// It says what held back the cleanup at that time. Whether an incident can follow the session of it is for
/// [`crate::dataset::IncidentFamily::qualify`].
fn is_known_by_its_database(target: &CollectionTarget, partition: &SourcePartition) -> bool {
    let is_named_so = *partition == SourcePartition::Target
        || partition.hidden_part() == Some(culprit_protocol::collector_fleet::MissingIdentity::Epoch);
    is_named_so
        && target.engine() == crate::ID
        && target.database().is_some_and(|database| database.incarnation.is_some())
}

fn require_cleanup_owner(context: &Context) -> Result<()> {
    if context.connection_generation().is_none_or(|generation| generation == 0) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if context.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        return context.require_database();
    }
    context.require_server()?;
    if !matches!(context.source_instance(), Some(member) if member.kind == SharedResourceKind::Instance) {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    if !context.is_qualified() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
