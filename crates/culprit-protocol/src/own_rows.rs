//! Which rows a saved capture may hold.
//!
//! The host checks the receipt, the place and the shape of a row, and that the capture belongs to this engine. Then the
//! engine says whether the row fits the read. It names neither the host's capture nor its row, and asks only for the
//! traits that it needs.

use crate::{
    CapturedRange, CollectionDescriptionFields, CollectionStop, CollectionTarget, DatasetFields, NativeReadContext,
    ObservedSample, SourcePartition,
    activity::{ActivityLock, RequestPoint, RequestSession},
    captured_snapshot::OperationalSource,
    settings::SettingObservation,
    source_observation::CollectionSource,
};
use culprit_model::{
    Result, SourceId, SourceState,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    locate_error,
    native_counters::{NativeCounterSample, NativeCounterSet},
    workload::StatementRuntimeDistribution,
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;

/// An engine's facts, with the datasets and questions that belong to them.
pub trait FactOwner: Sized {
    type Dataset: Copy;
    type Question: Copy + 'static;

    /// `None` for an engine whose reads never depend on the member of a server that answered.
    const MEMBER_READS: Option<MemberReads<Self::Dataset>>;
}

/// What an engine says about reads that reach one member of a server, or a resource that several databases share.
pub struct MemberReads<Dataset> {
    /// Whether a plain capture of the dataset can be about the one member that answered.
    pub of_one_member: fn(DatasetFields<Dataset>) -> bool,
    /// Whether the recorded place names that member well enough for the dataset.
    pub names_member: fn(DatasetFields<Dataset>, &CollectionTarget, &SourcePartition) -> bool,
    /// Whether a capture of this target's counters has to prove that its login may see them.
    pub needs_authority: fn(&CollectionTarget) -> bool,
    /// Whether a history from this source has to say which resource it is about.
    pub needs_history_scope: fn(source: &str) -> bool,
    /// Whether a failure is kept although the read couldn't name the member it happened on.
    pub keeps_failures_without_member: fn(&CollectionTarget, &SourcePartition, source: &str) -> bool,
}

/// The host's union of all engines' facts lends each engine its own, without a copy and without naming the engine.
/// `None` if the fact is another engine's. The host's row and its capture lend what they keep.
pub trait Lends<Own> {
    fn lend(&self) -> Option<&Own>;
}

/// The full type of an engine's facts in the host's union. A list of the engines can only name it with `()` for each type
/// that the host fills in, and that's what `Named` is.
pub trait Holds<Named> {
    type Own;
}

pub trait LendsMut<Own>: Lends<Own> {
    fn lend_mut(&mut self) -> Option<&mut Own>;
}

/// Validated operational capture target, native read bounds, and declared source coverages.
pub struct OperationalCapture<'a> {
    pub target: &'a CollectionTarget,
    pub context: NativeReadContext,
    pub sources: &'a [culprit_model::StateSourceCoverage],
}

/// Read-only operational window and capture accessors shared by live/retained capture envelopes and `SavedRead`.
pub trait OperationalWindowSource {
    /// Opening operational bounds `(target, observed_from)` of an in-progress operational paged snapshot, if valid.
    fn opening_operational_window(&self) -> Option<(&CollectionTarget, &str)>;
    /// Target, validated operational read context, and declared source coverages of an operational state snapshot.
    fn operational_capture(&self) -> Result<OperationalCapture<'_>>;
}

/// Build an [`OperationalCapture`] from any [`RowSource`] whose header is a valid `Operational` state snapshot.
pub fn operational_capture<Row>(source: &impl RowSource<Row>) -> Result<OperationalCapture<'_>> {
    let snapshot = source.operational_header().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    if !matches!(snapshot.dataset, DatasetFields::Operational) || !snapshot.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let (target, _) = source.target_partition();
    if matches!(target, CollectionTarget::ConfiguredConnection(_)) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let context = source.operational_context()?;
    Ok(OperationalCapture { target, context, sources: &snapshot.sources })
}

/// The host's capture, as an engine sees it when it judges a row.
pub trait RowSource<Row>: CollectionSource + OperationalSource<Row> + OperationalWindowSource {
    /// Whether the read recorded nothing about itself but its snapshot: no request, no question and no scope.
    fn is_bare(&self) -> bool;
    /// The same question about a capture that may still be written, with what is known of it by then. `None` as well if
    /// its header is wrong.
    fn bare_read(&self) -> Option<BareRead<'_, Self::NativeDataset>>;
    /// Where and when the read ran, from whichever receipt it has.
    fn read_context(&self) -> Result<NativeReadContext>;
}

/// A read that recorded nothing but what it asked of which sources.
pub struct BareRead<'a, Dataset> {
    pub dataset: DatasetFields<Dataset>,
    pub sources: Vec<&'a str>,
}

/// The capture in the engine's own terms, for a rule that takes the whole description. The caller has checked that the
/// scope is the one the read recorded.
pub fn describe<Row, Scope>(
    source: &impl RowSource<Row>,
    scope: impl FnOnce(&CollectionTarget, &str) -> Result<Scope>,
) -> Result<CollectionDescriptionFields<Scope>> {
    let snapshot = source.operational_header().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let (target, partition) = source.target_partition();
    if matches!(target, CollectionTarget::ConfiguredConnection(_)) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let description = CollectionDescriptionFields {
        target: target.clone(),
        partition: partition.clone(),
        source: SourceId::parse(source.source_name())?,
        observation: snapshot.observation_frame()?,
        continuity: source.continuity().clone(),
        scope: scope(target, source.source_name())?,
    };
    description.validate()?;
    Ok(description)
}

/// The bodies of a row that belong to no engine.
#[derive(Clone, Copy, Debug)]
pub enum SharedBody<'a> {
    Counters(&'a NativeCounterSet),
    /// The counters of one object of the catalog.
    Catalog(&'a NativeCatalogCounters),
    Gauge(&'a NativeCounterSample),
    RuntimeDistribution(&'a StatementRuntimeDistribution),
    Setting(&'a SettingObservation),
}

/// The host's row. The host says this once, for all engines.
pub trait StoredRow {
    fn sample(&self) -> ObservedSample<'_>;
    fn is_valid(&self) -> bool;
    fn shared_body(&self) -> Option<SharedBody<'_>>;
}

/// The host's own types inside an engine's facts. With them, an engine names its fact from the host's row alone, and the
/// row lends it.
pub trait HostRow: StoredRow + Clone + PartialEq {
    type Session: RequestSession;
    type Lock: ActivityLock;
    type Source;

    /// The key names what the row is about. A shared copy that hides a part of that name gives the row a new key.
    fn rename(&mut self, key: String);
}

/// A row as the rules of an engine read it: the one that the host keeps, or what a saved report gets of it. An engine
/// writes each rule once, for both.
pub trait EngineRow: StoredRow {
    /// The row that the host keeps. It names the host's types inside the facts.
    type Kept: HostRow;
}

impl<Row: HostRow> EngineRow for Row {
    type Kept = Row;
}

/// Facts whose type names the host's row that keeps them.
pub trait KeptFact {
    type Row: HostRow;
}

/// A request with the host's types for its session and its locks.
pub type RequestIn<Row> = RequestPoint<<Row as HostRow>::Session, <Row as HostRow>::Lock>;

/// The host's capture with its rows. It lends the scope that a snapshot or a bounded history recorded, unless the
/// read answered a question of its own.
pub trait HostSource:
    RowSource<<Self as HostSource>::Row, Record: From<<Self as HostSource>::Row>> + PartialEq + Sized
{
    type Row: HostRow<Source = Self>;
    /// Whether the capture holds what its request asked for.
    fn covers_request(&self) -> bool;
    fn captured_range(&self) -> Result<CapturedRange>;
}

/// A row, and the engine's own fact in it. `own` is `None` for a shared body and for a fact of another engine.
pub struct RowView<'a, Own, Row> {
    pub own: Option<&'a Own>,
    pub row: &'a Row,
}

impl<'a, Own, Row: StoredRow> RowView<'a, Own, Row> {
    /// Its counters, if nothing but their own key and scope names them.
    pub fn plain_counters(&self) -> Option<&'a NativeCounterSet> {
        let Some(SharedBody::Counters(counters)) = self.row.shared_body() else { return None };
        self.row.sample().is_plain_counters(counters).then_some(counters)
    }
}

impl<Own, Row> RowView<'_, Own, Row> {
    /// For an engine without a rule for shared bodies: its own fact is judged, everything else is left to the host.
    pub fn judge_own(&self, fits: impl FnOnce(&Own) -> bool) -> RowFits {
        self.own.map_or(RowFits::NoRule, |own| fits(own).into())
    }
}

/// The receipt of a question that the engine asked on purpose.
#[derive(Clone, Copy)]
pub struct Answered<'a> {
    pub execution: &'a NativeReadContext,
    /// How the read ended, if it declared exactly one row. Only then is a single row the whole answer.
    pub single: Option<SourceState>,
}

/// Which read a row came from, if the read recorded no scope of its own.
pub enum RowsOf<'a, Own: FactOwner> {
    /// The plain read of a dataset.
    Dataset(DatasetFields<Own::Dataset>),
    /// A question that names the rows of its answer.
    Question(Own::Question, Answered<'a>),
}

/// Whether a plain read may hold a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowFits {
    Yes,
    No,
    /// The engine has no rule for this row, and the shared rule decides. A row that only an engine can explain is
    /// refused.
    NoRule,
}

/// A row that isn't a sample. A read of the catalog has such rows.
#[derive(Clone, Copy)]
pub enum CatalogEntry<'a> {
    Setting(&'a SettingObservation),
    /// `None` is a definition in another form than the shared one.
    Definition(Option<&'a NativeCatalogDefinition>),
}

impl From<bool> for RowFits {
    fn from(fits: bool) -> Self {
        if fits { Self::Yes } else { Self::No }
    }
}

pub trait OwnRows<Source, Row>: FactOwner {
    /// Whether only this engine reads from a source with this name. A capture of another engine that names it is refused.
    fn reserves(source: &str) -> bool;

    /// What the engine wants of a read besides what every engine does. It is asked before any row, so that a read which
    /// found none is judged too. `scope` is what the engine recorded about the read itself.
    fn check_read(source: &Source, scope: Option<&Self>) -> Result<()>;

    /// Whether a read that recorded this scope may hold the row. There is no wider rule behind it: a scope without a
    /// rule for the row refuses it.
    fn scope_holds(&self, source: &Source, row: RowView<'_, Self, Row>) -> Result<bool>;

    /// Whether a read without a scope may hold the row. An error keeps the engine's own place in the code.
    fn row_fits(source: &Source, rows: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits>;

    /// Whether a read may hold this setting or definition.
    fn entry_fits(source: &Source, entry: CatalogEntry<'_>) -> Result<RowFits>;

    /// The one dataset that this row can come from. `None` if its stream says enough.
    fn only_from(&self) -> Option<DatasetFields<Self::Dataset>> {
        None
    }

    /// Which primary warehouse role a companion archive read proves, if `source` and `scope` establish one.
    fn companion_primary(source: &Source, scope: Option<&Self>) -> Option<crate::WarehousePrimary> {
        let _ = (source, scope);
        None
    }
}

/// Rows of a state stream that only an engine's own facts can key, validate, and judge for attribution completeness.
pub trait OwnStateRow {
    fn state_row_key(&self) -> Option<String>;
    fn state_attribution_is_complete(&self) -> bool;
    fn is_valid_state_row(&self, source: &str) -> bool;
}
