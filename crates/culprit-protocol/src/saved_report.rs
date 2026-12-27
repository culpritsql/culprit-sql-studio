//! What an engine makes of one saved capture, without a server and without the scan that it came from.
//!
//! The host checks the capture against its receipt and its owner. The engine explains the rows, and the host puts the
//! result where it was asked for. It finds the reports in the engine's list and names none of them.

mod history;
mod read;

pub use history::{
    SavedHistories, SavedHistory, SavedHistoryDecl, SavedHistoryReport, bind_saved_histories, keep_history,
};
pub use read::{IncompleteSource, Kept, LendsRead, LentRow, ReadBody, ReadRow, SavedRead};

use crate::{
    CollectionTarget, DatasetFields, StateSnapshotDescription, WindowMemoryGrantKind, own_rows::FactOwner,
    own_scan::TakesReads,
};
use culprit_model::{
    EngineId, Result, SharedResourceKind, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error,
    reports::memory_participants::MemoryParticipantsReport,
};
use serde_json::Value;

/// A capture of an engine, in its own types.
pub type OwnRead<'a, Own> = SavedRead<'a, Own, <Own as FactOwner>::Dataset>;

/// The original rows behind a report, for an answer that shows an entry beside what was read.
pub trait SavedRows<Fact> {
    /// A key that no row has is a broken report. It must never become another row or an entry without one.
    fn fact(&self, key: &str) -> Result<&Fact>;
    /// How an answer names the row without its native key.
    fn reference(&self, key: &str) -> String;
    /// What the read recorded about itself, if it did.
    fn scope(&self) -> Result<Option<&Fact>>;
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

type Explain<Own> = fn(&OwnRead<'_, Own>) -> Result<<Own as SavedReports>::Report>;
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
    /// `None` is a report that only the archive offers.
    pub local: Option<LocalReport<Own>>,
    /// `None` is a report that a window over the archive doesn't show.
    pub window: Option<WindowPart<Own::Report>>,
    pub explain: Explain<Own>,
}

/// Put a whole capture into a scan, beside the scan's own facts. It never replaces a fact with another one.
pub type Keep<Scan, Read> = fn(&mut Scan, Box<Read>) -> Result<()>;

/// An engine's facts, and every report that one saved capture of them can make.
pub trait SavedReports: FactOwner<Dataset: Sync + 'static> + 'static {
    type Kind: Copy + 'static;
    type Report: 'static;
    /// The host's whole capture, as the engine's facts hold it.
    type Read;
    const SAVED: &'static [SavedReportDecl<Self>];

    /// How a later scan keeps a capture that this report is made from. `None` if no scan does. One report can be made
    /// from several datasets, and a scan needn't have a place for each.
    fn keep<Scan: TakesReads<Self>>(
        kind: Self::Kind,
        dataset: DatasetFields<Self::Dataset>,
    ) -> Option<Keep<Scan, Self::Read>>;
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

type HostExplain<Fact, Dataset, Report> = Box<dyn Fn(&SavedRead<'_, Fact, Dataset>) -> Result<Report> + Send + Sync>;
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
pub struct SavedReport<Fact, Kind, Dataset, Report> {
    pub engine: EngineId,
    pub kind: Kind,
    pub datasets: Vec<DatasetFields<Dataset>>,
    pub archive: Archive,
    pub local: Option<SavedLocal<Fact, Report>>,
    pub window: Option<SavedWindow<Report>>,
    place: ReportPlace,
    sources: ReadSources,
    explain: HostExplain<Fact, Dataset, Report>,
}

impl<Fact, Kind, Dataset: PartialEq, Report> SavedReport<Fact, Kind, Dataset, Report> {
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

    pub fn explain(&self, read: &SavedRead<'_, Fact, Dataset>) -> Result<Report> {
        self.is_about(&read.context.target, &read.dataset)?;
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
        (self.explain)(read)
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
) -> impl Iterator<Item = SavedReport<Fact, Kind, Dataset, Report>>
where
    Own: SavedReports,
    Dataset: Copy + From<Own::Dataset> + PartialEq,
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
            explain: Box::new(move |read: &SavedRead<'_, Fact, Dataset>| {
                let asked = datasets.iter().copied().find(|&dataset| read.is_of(dataset));
                let dataset = asked.ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
                explain(&read.narrow(fact, dataset)?).map(report)
            }),
        }
    })
}

#[cfg(test)]
mod tests;
