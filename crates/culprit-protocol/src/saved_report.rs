//! What an engine makes of one saved capture, without a server and without the scan that it came from.
//!
//! The host checks the capture against its receipt and its owner. The engine explains the rows, and the host puts the
//! result where it was asked for. It finds the reports in the engine's list and names none of them.

use crate::{DatasetFields, NativeReadContext};
use culprit_model::{EngineId, Result, SourceOutcome, engine_access::EngineAccess, error_detail::DeliveryProblem};
use serde_json::Value;

/// One complete source of a saved capture, checked against its receipt.
pub struct SavedRead<'a, Fact> {
    pub context: NativeReadContext,
    pub source: SourceOutcome,
    pub facts: Vec<&'a Fact>,
    pub access: EngineAccess,
}

/// The original rows behind a report, for an answer that shows an entry beside what was read.
pub trait SavedRows<Fact> {
    /// A key that no row has is a broken report. It must never become another row or an entry without one.
    fn fact(&self, key: &str) -> Result<&Fact>;
    /// How an answer names the row without its native key.
    fn reference(&self, key: &str) -> String;
}

/// What a reader without the grant for query text gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithoutQueryGrant {
    Masked,
    Refused,
}

type Explain<Fact, Report> = fn(&SavedRead<'_, Fact>) -> Result<Report>;
type Local<Fact, Report> = fn(&Report, &dyn SavedRows<Fact>) -> Result<Value>;

pub struct SavedReportDecl<Fact: 'static, Kind: 'static, Dataset: 'static, Report: 'static> {
    pub kind: Kind,
    pub dataset: DatasetFields<Dataset>,
    /// The name that the archive offers it under. `None` is a report that only a local capture can make.
    pub archive: Option<&'static str>,
    pub without_query_grant: WithoutQueryGrant,
    pub explain: Explain<Fact, Report>,
    /// The JSON of a local capture, with the original row beside each entry.
    pub local: Local<Fact, Report>,
}

/// One report of this engine, in its own types.
pub type OwnSavedReport<Own> =
    SavedReportDecl<Own, <Own as SavedReports>::Kind, <Own as SavedReports>::Dataset, <Own as SavedReports>::Report>;

/// An engine's facts, and every report that one saved capture of them can make.
pub trait SavedReports: Sized + 'static {
    type Kind: Copy + 'static;
    type Dataset: Copy + 'static;
    type Report: 'static;
    const SAVED: &'static [OwnSavedReport<Self>];
}

type HostExplain<Fact, Report> = Box<dyn Fn(SavedRead<'_, Fact>) -> Result<Report> + Send + Sync>;
type HostLocal<Fact, Report> = Box<dyn Fn(&Report, &dyn SavedRows<Fact>) -> Result<Value> + Send + Sync>;

/// One saved report of any engine, over the unions of its host.
pub struct SavedReport<Fact, Kind, Dataset, Report> {
    pub engine: EngineId,
    pub kind: Kind,
    pub dataset: DatasetFields<Dataset>,
    pub archive: Option<&'static str>,
    pub without_query_grant: WithoutQueryGrant,
    explain: HostExplain<Fact, Report>,
    local: HostLocal<Fact, Report>,
}

impl<Fact, Kind, Dataset, Report> SavedReport<Fact, Kind, Dataset, Report> {
    pub fn explain(&self, read: SavedRead<'_, Fact>) -> Result<Report> {
        (self.explain)(read)
    }

    pub fn local(&self, report: &Report, rows: &dyn SavedRows<Fact>) -> Result<Value> {
        (self.local)(report, rows)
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
}

/// How an engine's own types stand in the unions of its host.
pub struct Place<Own: SavedReports, Fact, Kind, Report> {
    pub engine: EngineId,
    pub fact: fn(&Fact) -> Option<&Own>,
    pub kind: fn(Own::Kind) -> Kind,
    pub report: fn(Own::Report) -> Report,
    pub own_report: fn(&Report) -> Option<&Own::Report>,
}

/// Bind an engine's list to the unions of its host. A row of another engine refuses the read: it is never left out.
pub fn bind_saved_reports<Own, Fact, Kind, Dataset, Report>(
    place: Place<Own, Fact, Kind, Report>,
) -> impl Iterator<Item = SavedReport<Fact, Kind, Dataset, Report>>
where
    Own: SavedReports,
    Dataset: From<Own::Dataset>,
    Fact: 'static,
    Kind: 'static,
    Report: 'static,
{
    let Place { engine, fact, kind, report, own_report } = place;
    Own::SAVED.iter().map(move |declared| {
        let (explain, local) = (declared.explain, declared.local);
        SavedReport {
            engine: engine.clone(),
            kind: kind(declared.kind),
            dataset: declared.dataset.map_native(Dataset::from),
            archive: declared.archive,
            without_query_grant: declared.without_query_grant,
            explain: Box::new(move |read: SavedRead<'_, Fact>| {
                let facts = read
                    .facts
                    .into_iter()
                    .map(fact)
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| culprit_model::locate_error!(DeliveryProblem::Integrity.error()))?;
                let own = SavedRead { context: read.context, source: read.source, facts, access: read.access };
                explain(&own).map(report)
            }),
            local: Box::new(move |made: &Report, rows: &dyn SavedRows<Fact>| {
                let made = own_report(made).ok_or_else(|| DeliveryProblem::Integrity.error())?;
                local(made, &OwnRows { rows, own: fact })
            }),
        }
    })
}
