//! What a saved capture says about a database, for a scan that runs without a server.
//!
//! The host checks the capture against its receipt and its owner, and lends its rows. The engine reads them. It returns
//! one value for each place in the scan, and the host alone writes there.

use crate::{
    CollectionTarget, DatasetFields, ObservedSample, TelemetryCollection,
    captured_snapshot::history::definitions::QueryDefinitionEvidence,
    declared_reads::{CheckedRows, RowsOfReads},
    own_rows::FactOwner,
    recipes::RecipeSubject,
    saved_catalog::SavedCatalog,
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};
use culprit_model::{
    Capability, CaptureIdentity, CheckId, MeasurementScope, NativeQueryIdentity, Result, Source as DeclaredSource,
    SourceOutcome, TelemetryInterval, UtcInstant,
    catalog::{IndexStat, IndexUsageScope, MissingIndex, Setting, TableStat},
    derived_diagnosis::EvidenceUse,
    finding::FindingCause,
    i18n::Message,
    ledger::LimitsInUse,
    message,
    native_counters::NativeCounterSet,
    plan::{DeadlockReport, DefinitionPayload},
    posture::{AUDIT_TRAIL_SOURCE, UpkeepReading},
    replication::NativeReplicationSample,
    resources::{DataIoAccounting, Pressure, Replica, ResourceMetricSample, SequenceCapacity, SpaceUsage},
    wait_resources::{ObservedWaitResource, SharedThing},
    waits::NamedWait,
    workload::{
        Workload,
        family::{RecordedWork, StatementId},
        sampled::SampledTime,
    },
};
use std::convert::Infallible;

/// Every kind of capture that a source can give. What Culprit writes about itself isn't here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedSource<D> {
    QueryHistory,
    ResourceHistory,
    DeadlockHistory,
    Activity,
    Snapshot(DatasetFields<D>),
}

impl<D> SavedSource<D> {
    pub fn of(collection: TelemetryCollection<DatasetFields<D>>) -> Option<Self> {
        Some(match collection {
            TelemetryCollection::QueryHistory => Self::QueryHistory,
            TelemetryCollection::ResourceHistory => Self::ResourceHistory,
            TelemetryCollection::DeadlockHistory => Self::DeadlockHistory,
            TelemetryCollection::Activity => Self::Activity,
            TelemetryCollection::Snapshot(dataset) => Self::Snapshot(dataset),
            TelemetryCollection::Diagnostics
            | TelemetryCollection::DerivedDiagnosis
            | TelemetryCollection::CollectorConnections => return None,
        })
    }

    /// `None` means that the dataset belongs to another engine.
    pub fn try_map_native<N>(self, project: impl FnOnce(D) -> Option<N>) -> Option<SavedSource<N>> {
        Some(match self {
            Self::QueryHistory => SavedSource::QueryHistory,
            Self::ResourceHistory => SavedSource::ResourceHistory,
            Self::DeadlockHistory => SavedSource::DeadlockHistory,
            Self::Activity => SavedSource::Activity,
            Self::Snapshot(dataset) => SavedSource::Snapshot(dataset.try_map_native(project)?),
        })
    }
}

/// What a saved capture is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureSubject {
    OneDatabase,
    /// A server, pool, cluster or node, with every database there.
    WholeServer,
}

impl CaptureSubject {
    /// `None` for a saved connection, which names neither.
    pub fn of(target: &CollectionTarget) -> Option<Self> {
        match target {
            CollectionTarget::Database(_) => Some(Self::OneDatabase),
            CollectionTarget::Shared(_) => Some(Self::WholeServer),
            CollectionTarget::ConfiguredConnection(_) => None,
        }
    }

    /// What a recipe for this subject captures.
    pub fn of_recipe(subject: &RecipeSubject) -> Self {
        match subject {
            RecipeSubject::Database | RecipeSubject::DatabaseWhenAsked => Self::OneDatabase,
            RecipeSubject::Shared(_) => Self::WholeServer,
        }
    }
}

/// How the checks use one kind of capture. Every engine answers for every kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanUse<Read> {
    /// The engine reads it for a scan.
    Read(Read),
    /// The host reads it the same way for every engine.
    Shared,
    /// No check looks for findings in it, and none has to. The reason is published.
    EvidenceOnly(EvidenceUse),
    /// It could give findings, but these checks don't read it yet. Empty until a check is chosen.
    AwaitsCheck(Vec<CheckId>),
    /// The engine never collects it.
    NotCollected,
}

impl<Read> ScanUse<Read> {
    pub fn awaits<const N: usize>(checks: [CheckId; N]) -> Self {
        Self::AwaitsCheck(checks.into())
    }

    pub fn map<T>(self, read: impl FnOnce(Read) -> T) -> ScanUse<T> {
        match self {
            Self::Read(own) => ScanUse::Read(read(own)),
            Self::Shared => ScanUse::Shared,
            Self::EvidenceOnly(used_for) => ScanUse::EvidenceOnly(used_for),
            Self::AwaitsCheck(checks) => ScanUse::AwaitsCheck(checks),
            Self::NotCollected => ScanUse::NotCollected,
        }
    }
}

/// What the checks do with the rows of one source, in a capture that a scan reads. A capture can have many sources, and
/// a check that reads one of them says nothing about the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowUse {
    /// These checks look at the rows, for a finding or beside one.
    Judged(&'static [&'static str]),
    /// No check looks for findings in them, and none has to.
    EvidenceOnly(EvidenceUse),
    /// They could give findings, but these checks don't read them yet. Empty until a check is chosen.
    AwaitsCheck(&'static [&'static str]),
}

/// Why no saved capture brings something that a check needs, so only a live scan can run the check. The reason is
/// published with each capture that the check is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlyLive {
    /// It's in a log of the application, which a person opens beside a scan.
    ApplicationLog,
    /// No capture of this engine has the plan of a statement.
    NoSavedPlans,
    /// No capture of this engine says how often an index was read.
    NoSavedIndexReads,
    /// No capture of any engine says whether the server keeps an audit trail.
    NoSavedAuditTrail,
}

impl OnlyLive {
    /// Why no collector reads this source, on any engine. `None` for a source that a capture can bring.
    pub fn of_source(source: &str) -> Option<Self> {
        (source == AUDIT_TRAIL_SOURCE).then_some(Self::NoSavedAuditTrail)
    }

    pub fn message(self) -> Message {
        match self {
            Self::ApplicationLog => message!("collection.only_live.application_log"),
            Self::NoSavedPlans => message!("collection.only_live.no_saved_plans"),
            Self::NoSavedIndexReads => message!("collection.only_live.no_saved_index_reads"),
            Self::NoSavedAuditTrail => message!("collection.only_live.no_saved_audit_trail"),
        }
    }
}

/// What the reads say that a capture counted on each index. They all count since the same moment, so the oldest time on
/// any index is a start for all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedIndexReads {
    /// Whose reads they are.
    pub scope: IndexUsageScope,
    /// An index that somebody creates again gets another ID. Otherwise a row has to say how old its index is at most.
    pub new_index_has_new_id: bool,
    /// The part of an index's ID that names the member that listed it, if each member of a cluster counts for itself. The
    /// others list the same index with the same ID except for this part.
    pub id_names_member: Option<&'static str>,
}

/// The sources of one capture. `None` for one that nobody decided about.
pub type RowsBySource = Vec<(&'static str, Option<RowUse>)>;

/// Look up what an engine decided about each source that its read declares.
pub fn rows_by_source(
    declared: impl IntoIterator<Item = &'static str>,
    decided: &[(&'static str, RowUse)],
) -> RowsBySource {
    let of = |source| decided.iter().find(|(name, _)| *name == source).map(|(_, used)| *used);
    declared.into_iter().map(|source| (source, of(source))).collect()
}

/// A host's row, as an engine reads what every engine's rows can hold.
pub trait SavedRow {
    fn sample(&self) -> ObservedSample<'_>;
    fn counters(&self) -> Option<&NativeCounterSet>;
    fn sequence(&self) -> Option<&SequenceCapacity>;
}

/// One saved capture whose rows were checked together.
pub struct SavedCapture<'a, Own, Source, Row> {
    pub identity: &'a CaptureIdentity,
    pub source: &'a Source,
    /// What the engine recorded about the read itself.
    pub scope: Option<&'a Own>,
    /// The settings of the same database, as they were last read before this capture.
    pub settings: &'a [Setting],
    /// The statement texts of the same database, for a read that asks for them. `None` if none were saved.
    pub statements: Option<QueryDefinitionEvidence<'a, Source>>,
    /// The same capture one round earlier, for what counts only when it lasts. `None` if there is none in the last hour.
    pub before: Option<EarlierCapture<'a, Row>>,
    /// Each row, with its position in the capture.
    pub rows: Vec<(usize, &'a Row)>,
    pub complete: bool,
}

pub struct EarlierCapture<'a, Row> {
    pub rows: Vec<&'a Row>,
    pub complete: bool,
}

impl<'a, Own, Source, Row> SavedCapture<'a, Own, Source, Row> {
    pub fn rows(&self) -> impl Iterator<Item = &'a Row> {
        self.rows.iter().map(|&(_, row)| row)
    }

    /// The counters that came from this source.
    pub fn counters_of(&self, source: &'static str) -> impl Iterator<Item = &'a NativeCounterSet>
    where
        Row: SavedRow,
    {
        self.rows().filter(move |row| row.sample().is_from(source)).filter_map(SavedRow::counters)
    }

    /// A setting that holds a number.
    pub fn numeric_setting(&self, name: &str) -> Option<f64> {
        Setting::named(self.settings, name)?.value.trim().parse().ok().filter(|value: &f64| value.is_finite())
    }
}

/// How the sources of a capture stand in the scan.
pub enum ScanSources {
    /// As the capture itself says.
    AsRead,
    /// As the capture itself says. The checks know what it measured by these other names.
    AsReadAnd(Vec<SourceOutcome>),
    /// As the engine explains them. A source that it leaves out keeps the state that the scan already has for it.
    Explained(Vec<SourceOutcome>),
}

/// The parts of a scan that only one engine has. The host keeps each at its place and doesn't look inside.
pub trait OwnParts {
    /// Kept once for the whole scan.
    type Scan;
    /// Kept on each index.
    type Index;
    /// Kept beside the costs of a statement that every engine can report.
    type Costs;
}

/// An engine that has no such part.
impl OwnParts for Infallible {
    type Scan = Infallible;
    type Index = Infallible;
    type Costs = Infallible;
}

/// The tables and indexes that a scan already has.
pub trait ScanCatalog<Index> {
    fn each_table(&mut self, edit: &mut dyn FnMut(&mut TableStat));
    /// With what the engine keeps on the index.
    fn each_index(&mut self, edit: &mut dyn FnMut(&IndexStat, &mut Option<Index>));
}

/// Adds what was counted on tables and indexes to those that a scan already has.
pub type EditCatalog<Index> = Box<dyn FnOnce(&mut dyn ScanCatalog<Index>)>;

/// The statements that ran in the time of a capture, for an engine that reads them together with other things.
pub struct MeasuredWorkload<Costs> {
    pub workload: Workload,
    /// What only this engine measures about a statement, by the position of the statement in the workload.
    pub costs: Vec<(usize, Costs)>,
}

/// A row that counts the runs of one statement and has its text.
#[derive(Clone, Debug, PartialEq)]
pub struct StatementRow {
    /// As the workload names it.
    pub id: String,
    pub identity: NativeQueryIdentity,
    pub sql: DefinitionPayload,
    /// Its position in the capture.
    pub row: usize,
}

/// A fact that a scan can have several of.
#[derive(Clone, Debug, PartialEq)]
pub struct ObservedFact<Own> {
    /// The source that a live scan reads it from.
    pub source: &'static str,
    /// What the fact is about.
    pub scope: MeasurementScope,
    pub fact: Own,
}

/// What one capture adds to a scan. Each field is one place there.
pub struct ScanParts<Own, Recorded: OwnParts> {
    pub sources: ScanSources,
    pub pressure: Option<Pressure>,
    /// The rows count the connections of the database. The host keeps them with their clock and their last reset.
    pub counts_connections: bool,
    /// `None` means that the capture didn't read them. An empty list means that it found none.
    pub spaces: Option<Vec<SpaceUsage>>,
    pub sequences: Option<Vec<SequenceCapacity>>,
    pub suggested_indexes: Option<Vec<MissingIndex>>,
    pub upkeep: Option<UpkeepReading>,
    pub deadlocks: Option<CountedDeadlocks>,
    pub facts: Vec<Own>,
    pub observed: Vec<ObservedFact<Own>>,
    pub workload: Option<MeasuredWorkload<Recorded::Costs>>,
    /// A finding about one of these statements alone shows its text and rests on its row.
    pub statements: Vec<StatementRow>,
    pub recorded: Option<Recorded::Scan>,
    pub catalog: Option<EditCatalog<Recorded::Index>>,
    pub measured: Vec<MeasuredRow>,
    /// The rows that a finding about this subject rests on, by the key of the subject.
    pub about: Vec<(String, usize)>,
    /// The rows that a finding about the database itself rests on, for a capture of one database.
    pub about_the_database: Vec<usize>,
    /// The rows that a finding about the server itself rests on, for a capture of a whole server.
    pub about_the_server: Vec<usize>,
    /// The rows that every finding of a check rests on, by the name of the check. They say something about the whole
    /// server, so they are nobody's subject, also in a capture of one database.
    pub about_a_check: Vec<(&'static str, usize)>,
    /// The host keeps these for the hours to come.
    pub sampled: Option<ActiveSamples>,
    /// From these the host knows what the statements of the database do in an hour.
    pub logged: Option<LoggedWork>,
}

/// Deadlocks that a server counted without saying who took part in them.
pub struct CountedDeadlocks {
    pub report: DeadlockReport,
    /// The row with the counter, by its position in the capture.
    pub row: usize,
}

/// What a server saw of the active sessions of one database when it looked at them again and again.
#[derive(Clone, Debug, PartialEq)]
pub struct ActiveSamples {
    /// Between these moments, no sample is missing.
    pub from: UtcInstant,
    pub until: UtcInstant,
    /// Of all statements together.
    pub whole: SampledTime,
    pub statements: Vec<SampledStatement>,
    /// Its position in the capture. It stands for the whole read.
    pub row: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SampledStatement {
    pub id: StatementId,
    pub time: SampledTime,
    /// Where it is in the capture.
    pub rows: Vec<usize>,
}

/// What each statement did in the full parts of an hour that a report has from a log.
#[derive(Clone, Debug, PartialEq)]
pub struct LoggedWork {
    /// The report leaves out the ones that did least in the whole time that it read.
    pub statements: Vec<StatementRow>,
    /// The oldest first. Each begins where the one before it ends, and none is about two hours.
    pub parts: Vec<LoggedPart>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LoggedPart {
    pub interval: TelemetryInterval,
    /// Of each listed statement, in their order. One that didn't run has done nothing.
    pub listed: Vec<RecordedWork>,
    /// So many others ran, and this is what they did together.
    pub others: u32,
    pub work_of_others: RecordedWork,
}

/// The row that a finding with this cause rests on, by its position in the capture.
pub type MeasuredRow = (FindingCause, usize);

impl<Own, Recorded: OwnParts> ScanParts<Own, Recorded> {
    pub fn new(sources: ScanSources) -> Self {
        Self {
            sources,
            pressure: None,
            counts_connections: false,
            spaces: None,
            sequences: None,
            suggested_indexes: None,
            upkeep: None,
            deadlocks: None,
            facts: Vec::new(),
            observed: Vec::new(),
            workload: None,
            statements: Vec::new(),
            recorded: None,
            catalog: None,
            measured: Vec::new(),
            about: Vec::new(),
            about_the_database: Vec::new(),
            about_the_server: Vec::new(),
            about_a_check: Vec::new(),
            sampled: None,
            logged: None,
        }
    }
}

/// What a saved row holds about one copy of the data.
pub enum CopyFact<'a, Own> {
    Counted(&'a NativeReplicationSample),
    Own(&'a Own),
}

/// What the wait counters of a capture say about the database.
pub struct DatabaseWaits {
    pub waits: Vec<NamedWait>,
    pub measured: Vec<MeasuredRow>,
}

/// One sample of a resource history.
#[derive(Clone, Copy)]
pub struct SampledUse<'a> {
    pub accounting: DataIoAccounting,
    pub metrics: &'a [ResourceMetricSample],
}

/// `None` if the sample says nothing about a limit.
pub type ReadLimits = fn(SampledUse<'_>) -> Option<LimitsInUse>;

/// `None` if several sessions that wait for it have nothing in common.
pub type NameShared = fn(&ObservedWaitResource) -> Option<SharedThing>;

type ReadThemselves<Own, Source, Recorded> =
    fn(CheckedRows, &SavedCapture<'_, Own, Source, Own>) -> Result<ScanParts<Own, Recorded>>;
type ReadRows<Own, Source, Row, Recorded> = fn(&SavedCapture<'_, Own, Source, Row>) -> Result<ScanParts<Own, Recorded>>;

pub enum ScanRead<Own, Source, Row, Recorded: OwnParts> {
    Rows(ReadRows<Own, Source, Row, Recorded>),
    /// Its rows name statements. The host looks for their texts in the newest query history of the same database.
    WithStatements(ReadRows<Own, Source, Row, Recorded>),
    /// The rows are the engine's own facts, for a capture that keeps nothing else. The engine explains their sources.
    Facts(ReadRows<Own, Source, Own, Recorded>),
    /// A check looks at the rows as they are. [`Self::themselves`] makes this answer.
    Themselves(CheckedRows, ReadThemselves<Own, Source, Recorded>),
    /// The host keeps the checked counters. The rows are in the order of the capture.
    Waits(fn(&WaitCounterRead<'_>, &[&WaitCounterObservation]) -> Result<DatabaseWaits>),
    /// Each row is about one copy of the data, or about none that can be late. The host compares the capture with the
    /// one before it.
    Copies(fn(CopyFact<'_, Own>) -> Option<Replica>),
    /// Each row is a sample of a resource history. The host adds up how long each limit was reached, also in the
    /// captures before this one.
    Limits(ReadLimits),
    /// Each row is a session of a poll. The host counts in how many hours many of them waited for the same thing.
    SharedWaits(NameShared),
}

impl<Own: RowsOfReads + Clone, Source, Row, Recorded: OwnParts> ScanRead<Own, Source, Row, Recorded> {
    /// For a read whose `READ_BY` says that a check looks at its rows.
    pub fn themselves(rows: CheckedRows) -> Self {
        Self::Themselves(rows, CheckedRows::captured)
    }
}

/// An engine's answer for each kind of capture. It names every kind, so a new dataset doesn't compile without one.
///
/// It is about a capture of one database. The answer for a whole server is in [`SavedScans::use_for_a_server`].
pub type ScanAnswer<Own, Source, Row> = ScanUse<ScanRead<Own, Source, Row, <Own as SavedScans<Source, Row>>::Recorded>>;

/// An engine's facts, and what a scan does with each kind of capture that they come from.
pub trait SavedScans<Source, Row>: FactOwner + 'static {
    type Recorded: OwnParts;
    /// `NoSavedCatalog` for an engine that saves none.
    type Catalog: SavedCatalog<Self>;
    fn use_in_scan(source: SavedSource<Self::Dataset>) -> ScanAnswer<Self, Source, Row>;
    /// The answer for a capture of a whole server. Only checks that say they judge one see what is read from it. `None`
    /// if no check does and nothing else uses the capture.
    fn use_for_a_server(source: SavedSource<Self::Dataset>) -> Option<ScanAnswer<Self, Source, Row>>;
    /// What a capture that only this engine can read supplies, even if it has no rows, by the names that the checks know
    /// it by. A check that needs another capability is locked for it. The host knows what the captures supply that it
    /// reads the same way for every engine.
    fn supplies(source: SavedSource<Self::Dataset>) -> &'static [DeclaredSource];
    /// Why no capture of this engine brings a capability that one of its checks needs. `None` if one does.
    fn only_live(capability: Capability) -> Option<OnlyLive>;
    /// How to understand the reads in a capture of the indexes. `None` if it has none.
    fn index_reads() -> Option<SavedIndexReads>;
    /// Each source that this capture reads, by the declaration of the read itself, and what the checks do with its rows.
    /// Asked only for a capture that the engine reads for a scan. The others have one answer for all of their rows.
    fn rows(source: SavedSource<Self::Dataset>, subject: CaptureSubject) -> RowsBySource;
    /// The facts of a capture that a look back over many captures shows as they were recorded, one capture after the
    /// other. `None` for a capture that the host sums up with the others.
    fn shown_as_recorded(
        dataset: DatasetFields<Self::Dataset>,
        capture: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<Vec<Self>>>;
}

#[cfg(test)]
mod tests;
