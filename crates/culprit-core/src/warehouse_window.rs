//! One archive resource/window action. Native sections, published interpretations and missing history remain distinct.
use crate::{
    CollectedQueryWindowAnalysis, DerivedChange, DerivedFinding, IncidentAnalysisContext, IncidentReadReport,
    redact::catalog, telemetry::TelemetryCollection,
};
use culprit_model::{
    EngineId, GrammarProfile, LocalizedText, StateSourceCoverage, UtcInstant,
    redact::{HiddenValues, public},
    sql::redact_sql_for_grammar,
};
use culprit_protocol::{
    DiagnosticCaptureRef, WarehouseAnalysisLimitations, WindowJobsPoint, WindowMemoryGrantPoint, WindowNativeClock,
    WindowPublishedRules, WindowReplicationPoint, WindowRowPlacement, WindowWaitInterval,
};
use serde::Serialize;
use ts_rs::TS;

pub use comparison::compare_archived_windows;
pub use presentation::prepare_window_report_for_reader;

pub type WindowOriginal = culprit_protocol::WindowOriginal<TelemetryCollection>;
pub type WindowWorkload = culprit_protocol::WindowWorkload<CollectedQueryWindowAnalysis>;
pub type WarehouseWindowReport = culprit_protocol::WarehouseWindowReport<
    TelemetryCollection,
    CollectedQueryWindowAnalysis,
    IncidentReadReport,
    WarehouseAnalysisLimitations,
    WindowPublishedAnalysis,
    WindowTelemetry,
>;

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowPublishedAnalysis {
    pub context: IncidentAnalysisContext,
    pub limitations: Vec<String>,
    /// Identical complete published copies remain explicit without multiplying findings or changes.
    pub copies: Vec<DiagnosticCaptureRef>,
    /// Each original analysis keeps its own rules, source/member/epoch, clock and evaluation coverage.
    /// Unknown native placement remains visible separately; it is not silently selected by acquisition time.
    pub native_clock: WindowNativeClock,
    pub native_window_qualified: bool,
    pub rules: WindowPublishedRules,
    pub findings: Vec<WindowPublishedFinding>,
    /// The checks whose missing findings weren't there. A finding of any other check may only have gone unseen.
    pub conclusive_checks: Vec<String>,
    pub changes: Vec<WindowPublishedChange>,
    pub read_complete: bool,
}
#[derive(Clone, Debug, TS, culprit_model::EngineOwners)]
#[ts(export)]
pub struct WindowPublishedFinding {
    /// Authenticated capture owner, independent of the database display name.
    #[ts(skip)]
    pub(crate) engine: culprit_model::EngineId,
    pub finding: DerivedFinding,
    pub placement: WindowRowPlacement,
}

impl WindowPublishedFinding {
    pub fn engine(&self) -> &culprit_model::EngineId {
        &self.engine
    }
}

impl Serialize for WindowPublishedFinding {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        culprit_model::advice_sql::with_engine_presentation(&self.engine, || {
            let mut row = serializer.serialize_struct("WindowPublishedFinding", 2)?;
            row.serialize_field("finding", &self.finding)?;
            row.serialize_field("placement", &self.placement)?;
            row.end()
        })
    }
}
#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowPublishedChange {
    pub change: DerivedChange,
    pub placement: WindowRowPlacement,
}
#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowResourceCapture {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub samples: Vec<crate::ResourceSample>,
}

/// One capture as its engine recorded it. Its totals can overlap those of another capture.
#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowRecordedCapture {
    pub engine: EngineId,
    pub original: DiagnosticCaptureRef,
    pub observed_from: String,
    pub observed_until: String,
    pub read_complete: bool,
    pub sources: Vec<StateSourceCoverage>,
    pub facts: Vec<crate::facts::EngineFact>,
}

pub type WindowActivityPoint = culprit_protocol::WindowActivityPoint<crate::BlockingReport>;

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowStoragePoint {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub report: culprit_mssql::resources::space::report::StorageReport,
}

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowMemoryClerkPoint {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub report: culprit_model::GenericSection,
}

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowSpillPoint {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub report: culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport,
}

#[derive(Clone, Debug, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowSchemaCatalog {
    /// Whose tables they are. A window is about one database.
    pub engine: EngineId,
    pub observed_at: Option<UtcInstant>,
    pub tables: Vec<crate::TableStat>,
    pub indexes: Vec<crate::IndexStat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<culprit_model::catalog::ColumnInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub foreign_keys: Vec<culprit_model::catalog::ForeignKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_indexes: Vec<culprit_model::catalog::MissingIndex>,
}

impl WindowSchemaCatalog {
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
            && self.indexes.is_empty()
            && self.columns.is_empty()
            && self.foreign_keys.is_empty()
            && self.missing_indexes.is_empty()
    }

    /// The rows as a shared scan shows them. A window has no statements to compare the filter of an index with.
    pub fn redact_for_sharing(&mut self, grammar: &GrammarProfile) {
        let Self { engine, observed_at, tables, indexes, columns, foreign_keys, missing_indexes } = self;
        public((engine, observed_at));
        let mut hidden = HiddenValues::default();
        for table in tables {
            catalog::table(table, grammar, |text| redact_sql_for_grammar(text, grammar));
        }
        for index in indexes {
            catalog::index(index, Vec::new, grammar, &mut hidden);
        }
        columns.iter_mut().for_each(|column| catalog::column(column, grammar));
        foreign_keys.iter_mut().for_each(catalog::foreign_key);
        missing_indexes.iter_mut().for_each(catalog::missing_index);
    }
}

#[derive(Clone, Debug, Default, Serialize, TS)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct WindowTelemetry {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recorded: Vec<WindowRecordedCapture>,
    /// When each machine below a server had the least left, as its engine recorded it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<LocalizedText>,
    pub resources: Vec<WindowResourceCapture>,
    pub wait_intervals: Vec<WindowWaitInterval>,
    pub activity: Vec<WindowActivityPoint>,
    pub deadlocks: Vec<culprit_model::deadlock::Deadlock>,
    pub replication: Vec<WindowReplicationPoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage: Vec<WindowStoragePoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_clerks: Vec<WindowMemoryClerkPoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_grants: Vec<WindowMemoryGrantPoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spills: Vec<WindowSpillPoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<WindowJobsPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub schema: Option<WindowSchemaCatalog>,
}

impl WindowTelemetry {
    pub fn is_empty(&self) -> bool {
        self.recorded.is_empty()
            && self.resources.is_empty()
            && self.wait_intervals.is_empty()
            && self.activity.is_empty()
            && self.deadlocks.is_empty()
            && self.replication.is_empty()
            && self.storage.is_empty()
            && self.memory_clerks.is_empty()
            && self.memory_grants.is_empty()
            && self.spills.is_empty()
            && self.jobs.is_empty()
            && self.schema.as_ref().is_none_or(WindowSchemaCatalog::is_empty)
    }
}

mod comparison;
mod presentation;
