//! What an engine makes of one saved capture, without a server and without the scan that it came from.
//!
//! The host checks the capture against its receipt and its owner. The engine explains the rows, and the host puts the
//! result where it was asked for. It finds the reports in the engine's list and names none of them.

mod companions;
mod history;
mod query_history;
mod read;

pub use companions::{Companion, ReportInputs, RetainedBaseline, RetainedDefinition};
pub use history::{
    SavedHistories, SavedHistory, SavedHistoryDecl, SavedHistoryReport, bind_saved_histories, keep_history,
};
pub use query_history::{
    LocalQueryHistoryJson, ReferencedWait, SavedQueryHistories, SavedQueryHistory, SavedQueryHistoryDecl,
    SavedQueryHistoryReport, SavedQueryHistoryRows, bind_saved_query_histories,
};
pub use read::{IncompleteSource, Kept, LendsRead, LentRow, ReadBody, ReadRow, SavedRead};

use crate::{
    CollectionTarget, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
    StateSnapshotDescription, WarehousePrimary, WindowMemoryGrantKind,
    activity::ActivityFrameEvidence,
    captured_snapshot::{CapturedSnapshotRead, history::definitions::QueryDefinitionEvidence},
    own_rows::FactOwner,
    own_scan::TakesReads,
    query_definitions::ObjectDefinitionRecord,
};
use culprit_model::{
    EngineId, OriginalDigest, Result, SharedResourceKind, SourceOutcome, disclosure::SqlDisclosure,
    engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error,
    reports::memory_participants::MemoryParticipantsReport,
};
use serde_json::Value;
use std::cell::{Cell, OnceCell};

/// A capture of an engine, in its own types.
pub type OwnRead<'a, Own, Source = ()> = SavedRead<'a, Own, <Own as FactOwner>::Dataset, Source>;

/// Companion captures of an engine, in its own types.
pub type OwnCompanions<'a, Own, Source = (), Request = ()> =
    SavedCompanions<'a, Own, <Own as FactOwner>::Dataset, Source, Request>;

/// One object-definition row borrowed from an authenticated companion capture.
pub struct ReadObjectDefinition<'a, Fact> {
    pub source: &'a str,
    pub key: &'a str,
    pub version: &'a OriginalDigest,
    pub fact: &'a Fact,
    pub receipt: Option<DiagnosticEvidenceRef>,
}

impl<'a, Fact> Clone for ReadObjectDefinition<'a, Fact> {
    fn clone(&self) -> Self {
        Self {
            source: self.source,
            key: self.key,
            version: self.version,
            fact: self.fact,
            receipt: self.receipt.clone(),
        }
    }
}

impl<'a, Fact> ReadObjectDefinition<'a, Fact> {
    pub fn from_record(record: &'a ObjectDefinitionRecord<Fact>, receipt: Option<DiagnosticEvidenceRef>) -> Self {
        Self { source: &record.source, key: &record.key, version: &record.version, fact: &record.fact, receipt }
    }
}

/// Optional object-definition companion capture checked against its receipt.
pub struct SavedObjectDefinitions<'a, Fact, Source = ()> {
    pub source: &'a Source,
    pub capture: &'a DiagnosticCaptureRef,
    pub context: NativeReadContext,
    pub sources: Vec<SourceOutcome>,
    pub rows: Vec<ReadObjectDefinition<'a, Fact>>,
    pub read_complete: bool,
}

impl<'a, Fact, Source> Clone for SavedObjectDefinitions<'a, Fact, Source> {
    fn clone(&self) -> Self {
        Self {
            source: self.source,
            capture: self.capture,
            context: self.context.clone(),
            sources: self.sources.clone(),
            rows: self.rows.clone(),
            read_complete: self.read_complete,
        }
    }
}

impl<'a, Fact, Source> SavedObjectDefinitions<'a, Fact, Source> {
    pub fn narrow<Own>(
        &self,
        own: impl Fn(&'a Fact) -> Option<&'a Own>,
    ) -> Result<SavedObjectDefinitions<'a, Own, Source>> {
        let rows = self
            .rows
            .iter()
            .map(|row| {
                let fact = own(row.fact).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
                Ok(ReadObjectDefinition {
                    source: row.source,
                    key: row.key,
                    version: row.version,
                    fact,
                    receipt: row.receipt.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(SavedObjectDefinitions {
            source: self.source,
            capture: self.capture,
            context: self.context.clone(),
            sources: self.sources.clone(),
            rows,
            read_complete: self.read_complete,
        })
    }
}

/// Admitted owner access or a deferred admission check evaluated after primary integrity checks.
#[derive(Clone, Copy)]
pub enum SavedAccess<'a> {
    Admitted(EngineAccess),
    Deferred(&'a SavedAdmission<'a>),
}

/// One owner walk shared by the engine's first demand for access and the host's final publication check.
pub struct SavedAdmission<'a> {
    admit: &'a dyn Fn() -> Result<EngineAccess>,
    owner: OnceCell<Result<EngineAccess>>,
}

impl<'a> SavedAdmission<'a> {
    pub fn new(admit: &'a dyn Fn() -> Result<EngineAccess>) -> Self {
        Self { admit, owner: OnceCell::new() }
    }

    pub fn require(&self) -> Result<EngineAccess> {
        self.owner.get_or_init(self.admit).clone()
    }
}

type BaselineLoader<'a, Fact, Dataset, Source> = dyn Fn() -> Result<SavedRead<'a, Fact, Dataset, Source>> + 'a;

/// Optional baseline capture evaluated on demand after primary capture and definition binding succeed.
pub struct SavedBaseline<'a, Fact, Dataset, Source = ()> {
    load: std::rc::Rc<BaselineLoader<'a, Fact, Dataset, Source>>,
    read: Cell<bool>,
}

impl<'a, Fact, Dataset, Source> SavedBaseline<'a, Fact, Dataset, Source> {
    pub fn deferred(load: impl Fn() -> Result<SavedRead<'a, Fact, Dataset, Source>> + 'a) -> Self {
        Self { load: std::rc::Rc::new(load), read: Cell::new(false) }
    }

    pub fn resolve(&self) -> Result<SavedRead<'a, Fact, Dataset, Source>> {
        let baseline = (self.load)()?;
        self.read.set(true);
        Ok(baseline)
    }
}

/// Independent companion captures and admitted owner access paired with a saved report or query-history read.
pub struct SavedCompanions<'a, Fact, Dataset, Source = (), Request = ()> {
    pub access: Option<SavedAccess<'a>>,
    pub activity: Option<(&'a DiagnosticCaptureRef, &'a ActivityFrameEvidence<'a, Request, Source>)>,
    pub baseline: Option<SavedBaseline<'a, Fact, Dataset, Source>>,
    pub query_definitions: Option<QueryDefinitionEvidence<'a, Source>>,
    pub object_definitions: Option<SavedObjectDefinitions<'a, Fact, Source>>,
}

impl<Fact, Dataset, Source, Request> Default for SavedCompanions<'_, Fact, Dataset, Source, Request> {
    fn default() -> Self {
        Self::none()
    }
}

impl<'a, Fact, Dataset, Source, Request> SavedCompanions<'a, Fact, Dataset, Source, Request> {
    pub const fn none() -> Self {
        Self { access: None, activity: None, baseline: None, query_definitions: None, object_definitions: None }
    }

    pub const fn with_access(mut self, access: EngineAccess) -> Self {
        self.access = Some(SavedAccess::Admitted(access));
        self
    }

    pub fn with_deferred_access(mut self, access: &'a SavedAdmission<'a>) -> Self {
        self.access = Some(SavedAccess::Deferred(access));
        self
    }

    pub fn optional_access(&self) -> Result<Option<EngineAccess>> {
        match self.access {
            Some(SavedAccess::Admitted(access)) => Ok(Some(access)),
            Some(SavedAccess::Deferred(admission)) => admission.require().map(Some),
            None => Ok(None),
        }
    }

    pub fn require_access(&self) -> Result<EngineAccess> {
        self.optional_access()?.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    fn inputs(&self) -> ReportInputs<()> {
        ReportInputs {
            activity: self.activity.map(|_| ()),
            baseline: self.baseline.as_ref().map(|_| ()),
            query_definitions: self.query_definitions.map(|_| ()),
            object_definitions: self.object_definitions.as_ref().map(|_| ()),
        }
    }

    pub fn baseline(&self) -> Result<Option<SavedRead<'a, Fact, Dataset, Source>>> {
        self.baseline.as_ref().map(SavedBaseline::resolve).transpose()
    }

    pub fn narrow<Own, Narrow>(
        &self,
        own: impl Fn(&'a Fact) -> Option<&'a Own> + Copy + 'a,
        dataset: DatasetFields<Narrow>,
    ) -> Result<SavedCompanions<'a, Own, Narrow, Source, Request>>
    where
        Dataset: Copy + From<Narrow> + PartialEq + 'a,
        Narrow: Copy + 'a,
    {
        let baseline = self.baseline.as_ref().map(|baseline| {
            let load = std::rc::Rc::clone(&baseline.load);
            SavedBaseline::deferred(move || load()?.narrow(own, dataset))
        });
        let object_definitions = match &self.object_definitions {
            Some(definitions) => Some(definitions.narrow(own)?),
            None => None,
        };
        Ok(SavedCompanions {
            access: self.access,
            activity: self.activity,
            baseline,
            query_definitions: self.query_definitions,
            object_definitions,
        })
    }
}

/// The original rows behind a report, for an answer that shows an entry beside what was read.
pub trait SavedRows<Fact> {
    /// A key that no row has is a broken report. It must never become another row or an entry without one.
    fn fact(&self, key: &str) -> Result<&Fact>;
    /// How an answer names the row without its native key.
    fn reference(&self, key: &str) -> String;
    /// What the read recorded about itself, if it did.
    fn scope(&self) -> Result<Option<&Fact>>;
    /// Where the read took place.
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition);
}

/// An option of the scan command that names a saved capture of this report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachOption {
    pub name: &'static str,
    /// The catalog key of its help.
    pub help: &'static str,
}

/// What a whole capture names its source as, so another stream of the same source keeps the same type.
pub trait CaptureReadSource {
    type Source;
}

impl<Source, Row> CaptureReadSource for CapturedSnapshotRead<Source, Row> {
    type Source = Source;
}

impl CaptureReadSource for () {
    type Source = ();
}

/// What a whole capture names its activity request row as, so companion activity frames keep the same host type.
pub trait CaptureReadRequest: CaptureReadSource {
    type Request;
}

impl<Source, Row: crate::own_rows::HostRow> CaptureReadRequest for CapturedSnapshotRead<Source, Row> {
    type Request = crate::own_rows::RequestIn<Row>;
}

impl CaptureReadRequest for () {
    type Request = ();
}

/// What a reader without the grant for query text gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithoutQueryGrant {
    Masked,
    Refused,
}

/// What a report is about. A capture of anything else is refused before anybody opens its rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportPlace {
    Database,
    /// What several databases share. It never says anything about one of them.
    Shared(&'static [SharedResourceKind]),
    /// Either of the two. The report says itself which one was read.
    DatabaseOr(&'static [SharedResourceKind]),
}

impl ReportPlace {
    fn holds(self, target: &CollectionTarget) -> bool {
        match (self, target) {
            (Self::Shared(kinds) | Self::DatabaseOr(kinds), CollectionTarget::Shared(resource)) => {
                kinds.contains(&resource.kind)
            }
            (Self::Database | Self::DatabaseOr(_), target) => target.database().is_some(),
            (Self::Shared(_), _) => false,
        }
    }
}

/// Which sources of a capture a report is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadSources {
    /// The capture has to declare exactly one.
    One,
    /// At least one. The report says for each how its read ended.
    All,
    /// These, or as many of them as the capture asked, whatever else it asked.
    Only(&'static [&'static str]),
}

/// Whether the archive offers a report, under which name, and what its JSON shows beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Archive {
    NoRoute,
    /// The report and the rows that it was made from.
    Original(&'static str),
    /// Only the report, masked.
    Masked(&'static str),
}

impl Archive {
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::NoRoute => None,
            Self::Original(name) | Self::Masked(name) => Some(name),
        }
    }
}

type ExplainWithCompanions<Own> = for<'a> fn(
    &OwnRead<'a, Own, <Own as SavedReports>::Source>,
    &OwnCompanions<'a, Own, <Own as SavedReports>::Source, <Own as SavedReports>::Request>,
) -> Result<<Own as SavedReports>::Report>;

/// How a saved report explains its capture: from its own rows alone, or paired with its envelope and companions.
pub enum SavedExplain<Own: SavedReports> {
    Plain(fn(&OwnRead<'_, Own>) -> Result<Own::Report>),
    WithCompanions(ExplainWithCompanions<Own>),
}

impl<Own: SavedReports> Copy for SavedExplain<Own> {}
impl<Own: SavedReports> Clone for SavedExplain<Own> {
    fn clone(&self) -> Self {
        *self
    }
}

type ShowLocal<Own> = fn(&<Own as SavedReports>::Report, &dyn SavedRows<Own>, Option<SqlDisclosure>) -> Result<Value>;

/// How a report is shown on the machine that holds the capture.
pub struct LocalReport<Own: SavedReports> {
    pub without_query_grant: WithoutQueryGrant,
    /// Its JSON, with the original row beside each entry. `None` is the operator of that machine.
    pub json: ShowLocal<Own>,
}

/// What a window over the archive shows of a report.
pub enum WindowPart<Report> {
    /// The report as it is, among the reports that only one engine has.
    Listed,
    /// Who holds memory, beside what the reads of other engines found.
    Memory(WindowMemory<Report>),
}

pub struct WindowMemory<Report> {
    pub kind: WindowMemoryGrantKind,
    /// `None` is another report of the same engine.
    pub participants: fn(&Report) -> Option<&MemoryParticipantsReport>,
}

/// One report of an engine.
pub struct SavedReportDecl<Own: SavedReports> {
    pub kind: Own::Kind,
    /// The captures that it can explain.
    pub datasets: &'static [DatasetFields<Own::Dataset>],
    pub place: ReportPlace,
    pub sources: ReadSources,
    pub archive: Archive,
    /// Primary warehouse role when archive reads pair this report with companion captures.
    pub related: Option<WarehousePrimary>,
    /// `None` is a report that no option of the scan command attaches.
    pub attach_option: Option<AttachOption>,
    /// `None` is a report that only the archive offers.
    pub local: Option<LocalReport<Own>>,
    /// `None` is a report that a window over the archive doesn't show.
    pub window: Option<WindowPart<Own::Report>>,
    pub explain: SavedExplain<Own>,
}

/// Put a whole capture into a scan, beside the scan's own facts. It never replaces a fact with another one.
pub type Keep<Scan, Read> = fn(&mut Scan, Box<Read>) -> Result<()>;

/// An engine's facts, and every report that one saved capture of them can make.
pub trait SavedReports: FactOwner<Dataset: Sync + 'static> + 'static {
    type Kind: Copy + 'static;
    type Report: 'static;
    /// The host's whole capture, as the engine's facts hold it.
    type Read;
    /// A whole capture of settings, for an engine whose scan keeps one.
    type SettingRead;
    /// The host's capture description envelope, when companion-aware reports inspect it.
    type Source: 'static;
    /// The host's activity request row, when companion-aware reports inspect an activity frame.
    type Request: 'static;
    const SAVED: &'static [SavedReportDecl<Self>];

    /// How a later scan keeps a capture that this report is made from. `None` if no scan does. One report can be made
    /// from several datasets, and a scan needn't have a place for each.
    fn keep<Scan: TakesReads<Self>>(
        kind: Self::Kind,
        dataset: DatasetFields<Self::Dataset>,
    ) -> Option<Keep<Scan, Self::Read>>;

    /// How a later scan keeps a capture of settings that this report is made from.
    fn keep_settings<Scan: TakesReads<Self>>(_kind: Self::Kind) -> Option<Keep<Scan, Self::SettingRead>> {
        None
    }
}

/// The answer of the engine whose facts `_fact` lends. Its host knows the engine only by that place in its union, and
/// asks about a dataset of its own union. A dataset that the report isn't made from is kept by no scan.
pub fn keep<Own, Fact, Dataset, Scan>(
    _fact: fn(&Fact) -> Option<&Own>,
    kind: Own::Kind,
    dataset: DatasetFields<Dataset>,
) -> Option<Keep<Scan, Own::Read>>
where
    Own: SavedReports<Kind: PartialEq>,
    Dataset: From<Own::Dataset> + PartialEq,
    Scan: TakesReads<Own>,
{
    let declared = Own::SAVED.iter().find(|declared| declared.kind == kind)?;
    let own = declared.datasets.iter().find(|own| own.map_native(Dataset::from) == dataset)?;
    Own::keep(kind, *own)
}

/// The same for a capture of settings.
pub fn keep_settings<Own, Fact, Scan>(
    _fact: fn(&Fact) -> Option<&Own>,
    kind: Own::Kind,
) -> Option<Keep<Scan, Own::SettingRead>>
where
    Own: SavedReports<Kind: PartialEq>,
    Scan: TakesReads<Own>,
{
    let declared = Own::SAVED.iter().find(|declared| declared.kind == kind)?;
    declared
        .datasets
        .iter()
        .any(|dataset| matches!(dataset, DatasetFields::Settings))
        .then(|| Own::keep_settings(kind))
        .flatten()
}

type HostExplain<Fact, Dataset, Source, Request, Report> = Box<
    dyn for<'a> Fn(
            &SavedRead<'a, Fact, Dataset, Source>,
            &SavedCompanions<'a, Fact, Dataset, Source, Request>,
        ) -> Result<Report>
        + Send
        + Sync,
>;
type HostLocal<Fact, Report> =
    Box<dyn Fn(&Report, &dyn SavedRows<Fact>, Option<SqlDisclosure>) -> Result<Value> + Send + Sync>;

/// How a local capture shows a report of any engine.
pub struct SavedLocal<Fact, Report> {
    pub without_query_grant: WithoutQueryGrant,
    json: HostLocal<Fact, Report>,
}

impl<Fact, Report> SavedLocal<Fact, Report> {
    pub fn json(&self, report: &Report, rows: &dyn SavedRows<Fact>, policy: Option<SqlDisclosure>) -> Result<Value> {
        (self.json)(report, rows, policy)
    }
}

type HostParticipants<Report> = Box<dyn Fn(&Report) -> Option<&MemoryParticipantsReport> + Send + Sync>;

/// What a window shows of a report of any engine.
pub enum SavedWindow<Report> {
    Listed,
    Memory(SavedWindowMemory<Report>),
}

pub struct SavedWindowMemory<Report> {
    pub kind: WindowMemoryGrantKind,
    participants: HostParticipants<Report>,
}

impl<Report> SavedWindowMemory<Report> {
    pub fn participants<'a>(&self, report: &'a Report) -> Result<&'a MemoryParticipantsReport> {
        (self.participants)(report).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}

/// One saved report of any engine, over the unions of its host.
pub struct SavedReport<Fact, Kind, Dataset, Report, Source = (), Request = ()> {
    pub engine: EngineId,
    pub kind: Kind,
    pub datasets: Vec<DatasetFields<Dataset>>,
    pub archive: Archive,
    pub related: Option<WarehousePrimary>,
    pub attach_option: Option<AttachOption>,
    pub local: Option<SavedLocal<Fact, Report>>,
    pub window: Option<SavedWindow<Report>>,
    place: ReportPlace,
    sources: ReadSources,
    explain: HostExplain<Fact, Dataset, Source, Request, Report>,
}

impl<Fact, Kind, Dataset: PartialEq, Report, Source, Request>
    SavedReport<Fact, Kind, Dataset, Report, Source, Request>
{
    /// The sources whose rows the host lends. `None` is the whole capture.
    pub fn only_sources(&self) -> Option<&'static [&'static str]> {
        if let ReadSources::Only(sources) = self.sources { Some(sources) } else { None }
    }

    /// Whether the report can be about such a capture. The caller asks before it opens a row: a capture of another engine
    /// or of something else may be perfectly valid, and so may one that asked none of the report's sources.
    pub fn accepts(
        &self,
        target: &CollectionTarget,
        header: &StateSnapshotDescription<DatasetFields<Dataset>>,
    ) -> Result<()> {
        self.is_about(target, &header.dataset)?;
        if !self.is_asked_in(header) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }

    /// Whether the capture asked for what the report is made from. Its target can still be one that the report isn't about.
    pub fn is_asked_in(&self, header: &StateSnapshotDescription<DatasetFields<Dataset>>) -> bool {
        let asked = |only: &[&str]| header.sources.iter().any(|coverage| only.contains(&coverage.source.as_str()));
        self.datasets.contains(&header.dataset) && self.only_sources().is_none_or(asked)
    }

    fn is_about(&self, target: &CollectionTarget, dataset: &DatasetFields<Dataset>) -> Result<()> {
        if target.engine() != self.engine || !self.datasets.contains(dataset) || !self.place.holds(target) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }

    pub fn explain(&self, read: &SavedRead<'_, Fact, Dataset, Source>) -> Result<Report> {
        self.explain_with(read, &SavedCompanions::none())
    }

    pub fn explain_with<'a>(
        &self,
        read: &SavedRead<'a, Fact, Dataset, Source>,
        companions: &SavedCompanions<'a, Fact, Dataset, Source, Request>,
    ) -> Result<Report> {
        self.is_about(&read.context.target, &read.dataset)?;
        companions.inputs().check(self.related)?;
        let about = match self.sources {
            ReadSources::One => read.sources.len() == 1,
            ReadSources::All => !read.sources.is_empty(),
            ReadSources::Only(asked) => {
                !read.sources.is_empty()
                    && read.sources.iter().all(|coverage| asked.contains(&coverage.source.as_str()))
            }
        };
        if !about {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        (self.explain)(read, companions)
    }
}

struct OwnRows<'a, Fact, Own> {
    rows: &'a dyn SavedRows<Fact>,
    own: fn(&Fact) -> Option<&Own>,
}

impl<Fact, Own> SavedRows<Own> for OwnRows<'_, Fact, Own> {
    fn fact(&self, key: &str) -> Result<&Own> {
        (self.own)(self.rows.fact(key)?).ok_or_else(|| DeliveryProblem::Integrity.error())
    }

    fn reference(&self, key: &str) -> String {
        self.rows.reference(key)
    }

    fn scope(&self) -> Result<Option<&Own>> {
        let own = |scope| (self.own)(scope).ok_or_else(|| DeliveryProblem::Integrity.error());
        self.rows.scope()?.map(own).transpose()
    }

    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        self.rows.target_partition()
    }
}

/// How an engine's own types stand in the unions of its host.
pub struct Place<Own: SavedReports, Fact, Kind, Report> {
    pub engine: EngineId,
    pub fact: fn(&Fact) -> Option<&Own>,
    pub kind: fn(Own::Kind) -> Kind,
    pub report: fn(Own::Report) -> Report,
    pub own_report: fn(&Report) -> Option<&Own::Report>,
}

/// Bind an engine's list to the unions of its host.
pub fn bind_saved_reports<Own, Fact, Kind, Dataset, Report>(
    place: Place<Own, Fact, Kind, Report>,
) -> impl Iterator<Item = SavedReport<Fact, Kind, Dataset, Report, Own::Source, Own::Request>>
where
    Own: SavedReports,
    Dataset: Copy + From<Own::Dataset> + PartialEq + 'static,
    Fact: 'static,
    Kind: 'static,
    Report: 'static,
{
    let Place { engine, fact, kind, report, own_report } = place;
    Own::SAVED.iter().map(move |declared| {
        let (explain, datasets) = (declared.explain, declared.datasets);
        SavedReport {
            engine: engine.clone(),
            kind: kind(declared.kind),
            datasets: datasets.iter().map(|dataset| dataset.map_native(Dataset::from)).collect(),
            archive: declared.archive,
            related: match explain {
                SavedExplain::Plain(_) => None,
                SavedExplain::WithCompanions(_) => declared.related,
            },
            attach_option: declared.attach_option,
            local: declared.local.as_ref().map(|local| {
                let json = local.json;
                SavedLocal {
                    without_query_grant: local.without_query_grant,
                    json: Box::new(move |made: &Report, rows: &dyn SavedRows<Fact>, policy| {
                        let made = own_report(made).ok_or_else(|| DeliveryProblem::Integrity.error())?;
                        json(made, &OwnRows { rows, own: fact }, policy)
                    }) as HostLocal<Fact, Report>,
                }
            }),
            window: declared.window.as_ref().map(|window| match window {
                WindowPart::Listed => SavedWindow::Listed,
                WindowPart::Memory(memory) => {
                    let participants = memory.participants;
                    SavedWindow::Memory(SavedWindowMemory {
                        kind: memory.kind,
                        participants: Box::new(move |made: &Report| participants(own_report(made)?)),
                    })
                }
            }),
            place: declared.place,
            sources: declared.sources,
            explain: Box::new(move |read, companions| {
                let asked = datasets.iter().copied().find(|&dataset| read.is_of(dataset));
                let dataset = asked.ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
                let own_read = read.narrow(fact, dataset)?;
                let made = match explain {
                    SavedExplain::Plain(plain) => plain(&own_read.without_description())?,
                    SavedExplain::WithCompanions(with_companions) => {
                        let own_companions = companions.narrow(fact, dataset)?;
                        let made = with_companions(&own_read, &own_companions)?;
                        if let Some(baseline) = &own_companions.baseline
                            && !baseline.read.get()
                        {
                            return Err(DeliveryProblem::UnsupportedSchema.error());
                        }
                        made
                    }
                };
                Ok(report(made))
            }),
        }
    })
}

#[cfg(test)]
mod tests;
