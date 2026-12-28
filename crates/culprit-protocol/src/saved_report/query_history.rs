//! A report made from a saved query history and the statement definitions that came with it.

use super::{Archive, Place, ReportPlace, SavedCompanions, SavedReports, WithoutQueryGrant};
use crate::{
    CollectionTarget, ReferenceCoverage, TelemetryStream, WarehousePrimary,
    captured_snapshot::{
        CapturedReadRef, CapturedRecordReference,
        history::{ReferencedRuntime, definitions::QueryDefinitionEvidence},
    },
    own_rows::FactOwner,
    query_definitions::DefinitionSource,
    source_observation::CollectionSource,
    wait_semantics::{WaitCaptureCoverage, WaitCaptureState},
};
use culprit_model::{
    EngineId, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error,
    runtime_measurement::WaitMeasurement,
};
use serde_json::Value;

/// How a local capture formats the JSON envelope around a query-history report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalQueryHistoryJson {
    /// Wrap the report under its analysis key alongside native history bounds and runtime population membership.
    WithPopulation,
    /// Return the report's own public JSON payload directly (with local verification metadata).
    ReportOnly,
}

/// One wait-history row paired with its authenticated capture position.
pub struct ReferencedWait<'a> {
    pub reference: CapturedRecordReference,
    pub wait: &'a WaitMeasurement,
}

/// Stream-specific rows of an authenticated query-history capture.
pub enum SavedQueryHistoryRows<'a, 'rows, Statistics> {
    Runtime(&'rows [ReferencedRuntime<'a, Statistics>]),
    Waits(&'rows [ReferencedWait<'a>]),
}

impl<'a, 'rows, Statistics> Copy for SavedQueryHistoryRows<'a, 'rows, Statistics> {}
impl<'a, 'rows, Statistics> Clone for SavedQueryHistoryRows<'a, 'rows, Statistics> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, 'rows, Statistics> SavedQueryHistoryRows<'a, 'rows, Statistics> {
    pub fn runtime(self) -> Result<&'rows [ReferencedRuntime<'a, Statistics>]> {
        match self {
            Self::Runtime(rows) => Ok(rows),
            Self::Waits(_) => Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
        }
    }

    pub fn waits(self) -> Result<&'rows [ReferencedWait<'a>]> {
        match self {
            Self::Waits(rows) => Ok(rows),
            Self::Runtime(_) => Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
        }
    }
}

/// One saved query history, checked against its receipt, with optional clocks, wait semantics, and definitions.
pub struct SavedQueryHistory<'a, 'rows, Source: DefinitionSource, Statistics> {
    pub source: &'a Source,
    pub read: &'a CapturedReadRef,
    pub reference_coverage: &'a ReferenceCoverage,
    pub rows: SavedQueryHistoryRows<'a, 'rows, Statistics>,
    pub selected_rows: u32,
    pub read_complete: bool,
    pub collected_from: Option<&'a str>,
    pub collected_until: Option<&'a str>,
    pub wait_capture: Option<(WaitCaptureState, WaitCaptureCoverage)>,
    pub definitions: Option<QueryDefinitionEvidence<'a, Source>>,
}

impl<'a, Source: DefinitionSource, Statistics> SavedQueryHistory<'a, '_, Source, Statistics> {
    pub const fn runtime_read(&self) -> &'a CapturedReadRef {
        self.read
    }
}

type Explain<Own, Source, Statistics> = for<'a, 'rows> fn(
    &SavedQueryHistory<'a, 'rows, Source, Statistics>,
    &SavedCompanions<'a, Own, <Own as FactOwner>::Dataset, Source, <Own as SavedReports>::Request>,
) -> Result<<Own as SavedReports>::Report>;

/// One report about such a query history.
pub struct SavedQueryHistoryDecl<
    Own: SavedQueryHistories<Source, Statistics>,
    Source: DefinitionSource + CollectionSource + 'static,
    Statistics: 'static,
> {
    pub kind: Own::Kind,
    pub stream: TelemetryStream,
    pub place: ReportPlace,
    pub archive: Archive,
    pub related: Option<WarehousePrimary>,
    pub without_query_grant: WithoutQueryGrant,
    pub local_json: LocalQueryHistoryJson,
    /// Its JSON on the machine that holds the capture. `None` is the operator of that machine.
    pub json: fn(&Own::Report, Option<SqlDisclosure>) -> Result<Value>,
    pub explain: Explain<Own, Source, Statistics>,
}

/// An engine with a report made from a saved query history.
pub trait SavedQueryHistories<Source: DefinitionSource + CollectionSource + 'static, Statistics: 'static>:
    SavedReports<Source = Source>
{
    const QUERY_HISTORIES: &'static [SavedQueryHistoryDecl<Self, Source, Statistics>];
}

type HostExplain<Fact, Dataset, Source, Request, Statistics, Report> = Box<
    dyn for<'a, 'rows> Fn(
            &SavedQueryHistory<'a, 'rows, Source, Statistics>,
            &SavedCompanions<'a, Fact, Dataset, Source, Request>,
        ) -> Result<Report>
        + Send
        + Sync,
>;
type HostJson<Report> = Box<dyn Fn(&Report, Option<SqlDisclosure>) -> Result<Value> + Send + Sync>;

/// One report about a query history of any engine, over the unions of its host.
pub struct SavedQueryHistoryReport<
    Source: DefinitionSource,
    Statistics,
    Kind,
    Report,
    Fact = (),
    Dataset = (),
    Request = (),
> {
    pub engine: EngineId,
    pub kind: Kind,
    pub stream: TelemetryStream,
    pub archive: Archive,
    pub related: Option<WarehousePrimary>,
    pub without_query_grant: WithoutQueryGrant,
    pub local_json: LocalQueryHistoryJson,
    place: ReportPlace,
    json: HostJson<Report>,
    explain: HostExplain<Fact, Dataset, Source, Request, Statistics, Report>,
}

impl<Source: DefinitionSource + CollectionSource, Statistics, Kind, Report, Fact, Dataset, Request>
    SavedQueryHistoryReport<Source, Statistics, Kind, Report, Fact, Dataset, Request>
{
    /// Whether the report can be about such a capture.
    pub fn accepts(&self, target: &CollectionTarget) -> Result<()> {
        if target.engine() != self.engine || !self.place.holds(target) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }

    pub fn accepts_stream(&self, target: &CollectionTarget, stream: TelemetryStream) -> Result<()> {
        self.accepts(target)?;
        if stream != self.stream {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }

    pub fn explain(&self, history: &SavedQueryHistory<'_, '_, Source, Statistics>) -> Result<Report> {
        self.explain_with(history, &SavedCompanions::none())
    }

    pub fn explain_with<'a>(
        &self,
        history: &SavedQueryHistory<'a, '_, Source, Statistics>,
        companions: &SavedCompanions<'a, Fact, Dataset, Source, Request>,
    ) -> Result<Report> {
        self.accepts(history.source.target_partition().0)?;
        (self.explain)(history, companions)
    }

    pub fn json(&self, report: &Report, policy: Option<SqlDisclosure>) -> Result<Value> {
        (self.json)(report, policy)
    }
}

/// Bind an engine's list to the unions of its host.
pub fn bind_saved_query_histories<Own, Fact, Dataset, Source, Statistics, Kind, Report>(
    place: Place<Own, Fact, Kind, Report>,
) -> impl Iterator<Item = SavedQueryHistoryReport<Source, Statistics, Kind, Report, Fact, Dataset, Own::Request>>
where
    Own: SavedQueryHistories<Source, Statistics>,
    Dataset: Copy + From<Own::Dataset> + PartialEq + 'static,
    Fact: 'static,
    Source: DefinitionSource + CollectionSource + 'static,
    Statistics: 'static,
    Kind: 'static,
    Report: 'static,
{
    let Place { engine, fact, kind, report, own_report } = place;
    Own::QUERY_HISTORIES.iter().map(move |declared| {
        let (explain, json) = (declared.explain, declared.json);
        SavedQueryHistoryReport {
            engine: engine.clone(),
            kind: kind(declared.kind),
            stream: declared.stream,
            archive: declared.archive,
            related: declared.related,
            without_query_grant: declared.without_query_grant,
            local_json: declared.local_json,
            place: declared.place,
            json: Box::new(move |made: &Report, policy| json(own_report(made).ok_or_else(broken)?, policy)),
            explain: Box::new(move |history, companions| {
                let own_companions = SavedCompanions {
                    access: companions.access,
                    activity: companions.activity,
                    baseline: match &companions.baseline {
                        Some(_) => return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error())),
                        None => None,
                    },
                    query_definitions: companions.query_definitions.or(history.definitions),
                    object_definitions: match &companions.object_definitions {
                        Some(definitions) => Some(definitions.narrow(fact)?),
                        None => None,
                    },
                };
                explain(history, &own_companions).map(report)
            }),
        }
    })
}

fn broken() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
