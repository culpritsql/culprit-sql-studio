//! A whole history that an engine keeps in rows of its own, read from one saved capture. It has no header that all engines
//! share: the engine recorded itself what the history covers.

use super::{Archive, AttachOption, Place, ReportPlace, SavedReports, WithoutQueryGrant};
use crate::{CollectionTarget, own_scan::ScanFacts};
use culprit_model::{EngineId, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use serde_json::Value;

/// One saved history, checked against its receipt.
pub struct SavedHistory<'a, Fact, Interval> {
    /// What the read calls itself.
    pub source: &'a str,
    /// What the engine recorded about the history.
    pub scope: &'a Fact,
    /// The intervals that are still here, in the order of the read.
    pub rows: Vec<&'a Interval>,
    /// Whether none is missing.
    pub complete: bool,
}

type OwnHistory<'a, Own> = SavedHistory<'a, Own, <Own as SavedHistories>::Interval>;
type Explain<Own> = fn(&OwnHistory<'_, Own>) -> Result<<Own as SavedReports>::Report>;

/// One report about such a history.
pub struct SavedHistoryDecl<Own: SavedHistories> {
    pub kind: Own::Kind,
    pub place: ReportPlace,
    pub archive: Archive,
    pub attach_option: Option<AttachOption>,
    pub without_query_grant: WithoutQueryGrant,
    /// Its JSON on the machine that holds the capture. `None` is the operator of that machine.
    pub json: fn(&Own::Report, Option<SqlDisclosure>) -> Result<Value>,
    pub explain: Explain<Own>,
}

/// An engine with a history in rows of its own.
pub trait SavedHistories: SavedReports {
    type Interval: 'static;
    /// The host's whole capture, as the engine's facts hold it.
    type History;
    const HISTORIES: &'static [SavedHistoryDecl<Self>];

    /// A later scan keeps the capture beside its own facts, and never in place of another one.
    fn keep_history<Scan: ScanFacts<Self>>(scan: &mut Scan, read: Box<Self::History>) -> Result<()>;
}

/// The engine whose facts `_fact` lends keeps the history. Its host knows the engine only by that place in its union.
pub fn keep_history<Own, Fact, Scan>(
    _fact: fn(&Fact) -> Option<&Own>,
    scan: &mut Scan,
    read: Box<Own::History>,
) -> Result<()>
where
    Own: SavedHistories,
    Scan: ScanFacts<Own>,
{
    Own::keep_history(scan, read)
}

type HostExplain<Fact, Interval, Report> =
    Box<dyn Fn(&SavedHistory<'_, Fact, Interval>) -> Result<Report> + Send + Sync>;
type HostJson<Report> = Box<dyn Fn(&Report, Option<SqlDisclosure>) -> Result<Value> + Send + Sync>;

/// One report about a history of any engine, over the unions of its host.
pub struct SavedHistoryReport<Fact, Interval, Kind, Report> {
    pub engine: EngineId,
    pub kind: Kind,
    pub archive: Archive,
    pub attach_option: Option<AttachOption>,
    pub without_query_grant: WithoutQueryGrant,
    place: ReportPlace,
    json: HostJson<Report>,
    explain: HostExplain<Fact, Interval, Report>,
}

impl<Fact, Interval, Kind, Report> SavedHistoryReport<Fact, Interval, Kind, Report> {
    /// Whether the report can be about such a capture. The caller asks before it opens a row: a history of another engine
    /// may be perfectly valid.
    pub fn accepts(&self, target: &CollectionTarget) -> Result<()> {
        if target.engine() != self.engine || !self.place.holds(target) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }

    pub fn explain(&self, history: &SavedHistory<'_, Fact, Interval>) -> Result<Report> {
        (self.explain)(history)
    }

    pub fn json(&self, report: &Report, policy: Option<SqlDisclosure>) -> Result<Value> {
        (self.json)(report, policy)
    }
}

/// Bind an engine's list to the unions of its host.
pub fn bind_saved_histories<Own, Fact, Interval, Kind, Report>(
    place: Place<Own, Fact, Kind, Report>,
    interval: fn(&Interval) -> Option<&Own::Interval>,
) -> impl Iterator<Item = SavedHistoryReport<Fact, Interval, Kind, Report>>
where
    Own: SavedHistories,
    Fact: 'static,
    Interval: 'static,
    Kind: 'static,
    Report: 'static,
{
    let Place { engine, fact, kind, report, own_report } = place;
    Own::HISTORIES.iter().map(move |declared| {
        let (explain, json) = (declared.explain, declared.json);
        SavedHistoryReport {
            engine: engine.clone(),
            kind: kind(declared.kind),
            archive: declared.archive,
            attach_option: declared.attach_option,
            without_query_grant: declared.without_query_grant,
            place: declared.place,
            json: Box::new(move |made: &Report, policy| json(own_report(made).ok_or_else(broken)?, policy)),
            explain: Box::new(move |history: &SavedHistory<'_, Fact, Interval>| {
                explain(&narrow(history, fact, interval)?).map(report)
            }),
        }
    })
}

/// The same history with the types of one engine. A scope or a row of another engine refuses it.
fn narrow<'a, Fact, Interval, Own, OwnInterval>(
    history: &SavedHistory<'a, Fact, Interval>,
    fact: fn(&Fact) -> Option<&Own>,
    interval: fn(&Interval) -> Option<&OwnInterval>,
) -> Result<SavedHistory<'a, Own, OwnInterval>> {
    let rows: Option<_> = history.rows.iter().map(|&row| interval(row)).collect();
    Ok(SavedHistory {
        source: history.source,
        scope: fact(history.scope).ok_or_else(|| locate_error!(broken()))?,
        rows: rows.ok_or_else(|| locate_error!(broken()))?,
        complete: history.complete,
    })
}

fn broken() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
