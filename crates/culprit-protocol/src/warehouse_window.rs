//! Bounded warehouse windows and their admitted report slots.
use crate::{
    CollectedEvidenceMetrics, DiagnosticCaptureRef, EvidenceGap, PublishedResourceCursor, PublishedResourceGap,
    PublishedResourceRequest, PublishedResourceSelector, PublishedResourceWindow, canonical_time,
};
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS: u32 = 1;
pub const MAX_WAREHOUSE_WINDOW_PAGE_ROWS: u32 = 8;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseWindowView {
    /// Already-published answers with exact authenticated lineage; raw workload is not implicitly reconstructed.
    PublishedAnswers,
    /// Full compatible native workload interpretation, within the SAME unchanged action limits.
    CompatibleWorkload,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseWindowQuery {
    pub resource: PublishedResourceSelector,
    pub window: PublishedResourceWindow,
    /// Independent collector/publication cutoff, never the native end of this workload.
    pub as_of: String,
    pub view: WarehouseWindowView,
    /// Published-analysis captures per page; native workload reconstruction is one bounded whole-window action.
    pub page_rows: u32,
    pub after: Option<PublishedResourceCursor>,
}
impl WarehouseWindowQuery {
    pub fn validate(&self) -> Result<()> {
        self.resource.validate()?;
        if self.page_rows == 0
            || self.page_rows > MAX_WAREHOUSE_WINDOW_PAGE_ROWS
            || self.view == WarehouseWindowView::CompatibleWorkload && self.after.is_some()
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        PublishedResourceRequest {
            as_of: self.as_of.clone(),
            window: Some(self.window.clone()),
            after: self.after.clone(),
            page_rows: self.page_rows,
        }
        .validate()
    }
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowOriginal<Collection> {
    pub original: DiagnosticCaptureRef,
    pub collection: Collection,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WindowNativeClock {
    Interval { from: String, until: String },
    Observation { from: String, until: String },
    Unknown,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseWindowGap {
    NoPublishedOriginals,
    NoPublishedAnalyses,
    MorePublishedAnalyses,
    PublicationDiscovery { gaps: Vec<PublishedResourceGap> },
    OriginalLimit,
    UnsupportedOriginal { original: DiagnosticCaptureRef },
    OriginalUnavailable { original: DiagnosticCaptureRef, gaps: Vec<EvidenceGap> },
    UnplacedNativeClock { original: DiagnosticCaptureRef },
    RawWithoutPublishedAnalysis { original: DiagnosticCaptureRef },
    UnavailableAnalysisInputs { analysis: DiagnosticCaptureRef },
    IncompletePublishedAnalysis { analysis: DiagnosticCaptureRef },
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[ts(rename = "WarehouseWindowReportFields", export_to = "protocol/")]
pub struct WarehouseWindowReport<Collection, Analysis, Incident, Limitation, Publication, Telemetry> {
    pub request: WarehouseWindowQuery,
    /// Candidate traversal only. True does not establish configured fleet, full native population or health.
    pub discovery_complete: bool,
    pub originals: Vec<WindowOriginal<Collection>>,
    pub workload: WindowWorkload<Analysis>,
    pub next: Option<PublishedResourceCursor>,
    pub incidents: Incident,
    pub incident_limitations: Vec<Limitation>,
    pub published: Vec<Publication>,
    pub gaps: Vec<WarehouseWindowGap>,
    pub archive_work: CollectedEvidenceMetrics,
    /// Shared source-owned wording; typed gaps and original authority remain separately available.
    pub qualifications: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub telemetry: Option<Telemetry>,
}

impl WindowNativeClock {
    /// Normalize bounds supplied by the existing authenticated source, preserving their clock basis.
    pub fn from_bounds(from: &str, until: &str, interval: bool) -> Self {
        match (canonical_time(from), canonical_time(until)) {
            (Ok(from), Ok(until)) if interval => Self::Interval { from, until },
            (Ok(from), Ok(until)) => Self::Observation { from, until },
            _ => Self::Unknown,
        }
    }

    pub fn overlaps(&self, window: &PublishedResourceWindow) -> Result<Option<bool>> {
        let (from, until) = match self {
            Self::Interval { from, until } | Self::Observation { from, until } => (from, until),
            Self::Unknown => return Ok(None),
        };
        let parse = |value: &str| {
            chrono::DateTime::parse_from_rfc3339(value)
                .ok()
                .filter(|value| value.offset().local_minus_utc() == 0)
                .ok_or_else(|| DeliveryProblem::Integrity.error())
        };
        let (from, until, start, end) = (parse(from)?, parse(until)?, parse(&window.from)?, parse(&window.until)?);
        if from > until || start >= end {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(Some(if from == until { from >= start && from < end } else { from < end && until > start }))
    }
}

#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WindowWorkload<Analysis> {
    NotRequested,
    Evaluated { analysis: Box<Analysis> },
}
impl<Analysis> WindowWorkload<Analysis> {
    pub fn analysis(&self) -> Option<&Analysis> {
        match self {
            Self::NotRequested => None,
            Self::Evaluated { analysis } => Some(analysis),
        }
    }
}

impl WarehouseWindowGap {
    pub fn explanation(&self) -> String {
        match self {
            Self::NoPublishedOriginals => culprit_model::t!("window.reader.no_originals"),
            Self::NoPublishedAnalyses => culprit_model::t!("window.reader.no_answers"),
            Self::MorePublishedAnalyses => culprit_model::t!("window.reader.more"),
            Self::PublicationDiscovery { .. } => culprit_model::t!("window.reader.discovery_gap"),
            Self::OriginalLimit => culprit_model::t!("window.reader.original_limit"),
            Self::UnsupportedOriginal { .. } => culprit_model::t!("window.reader.unsupported"),
            Self::OriginalUnavailable { .. } => culprit_model::t!("window.reader.unavailable"),
            Self::UnplacedNativeClock { .. } => culprit_model::t!("window.reader.unplaced"),
            Self::RawWithoutPublishedAnalysis { .. } => culprit_model::t!("window.reader.raw_only"),
            Self::UnavailableAnalysisInputs { .. } => culprit_model::t!("window.reader.unavailable_inputs"),
            Self::IncompletePublishedAnalysis { .. } => culprit_model::t!("window.reader.incomplete"),
        }
    }
}
