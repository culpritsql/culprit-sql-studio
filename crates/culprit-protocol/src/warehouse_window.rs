//! Bounded warehouse windows and their admitted report slots.
use crate::{
    CollectedComparisonGap, CollectedEvidenceMetrics, DamagedRows, DiagnosticCaptureRef, EvidenceGap,
    EvidenceGapReason, PublishedResourceCursor, PublishedResourceGap, PublishedResourceRequest,
    PublishedResourceSelector, PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswers},
    published_resources::field,
};
use culprit_model::{
    LocalizedText, Result, SharedResourceIdentity, UtcInstant,
    changes::QueryChange,
    coverage::UnreadFiles,
    derived_diagnosis::CollectedQueryPopulation,
    error_detail::DeliveryProblem,
    format::short_when,
    i18n::{Message, MessageValue},
    message,
};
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
    /// Of those only the findings about what may cause trouble later, and only if the newest analysis that could look
    /// still found them.
    EarlyWarnings,
    /// Everything that was measured in the window. Its query history is read whole, and the rest as far as the unchanged
    /// limits reach, the most useful captures first.
    CompatibleWorkload,
    /// Interpret only published query history intervals. Activity and other sources
    /// are outside the requested population and must not consume this read's budget.
    QueryHistory,
}

impl WarehouseWindowView {
    /// Whether it reads stored analyses, page by page.
    pub fn is_paged(self) -> bool {
        match self {
            Self::PublishedAnswers | Self::EarlyWarnings => true,
            Self::CompatibleWorkload | Self::QueryHistory => false,
        }
    }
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
        field("page_rows", (1..=MAX_WAREHOUSE_WINDOW_PAGE_ROWS).contains(&self.page_rows))?;
        field("after", self.view.is_paged() || self.after.is_none())?;
        PublishedResourceRequest {
            as_of: self.as_of.clone(),
            window: Some(self.window.clone()),
            after: self.after.clone(),
            page_rows: self.page_rows,
        }
        .validate()
    }
}

/// Two windows of one database, read one after the other under the same publication cutoff.
#[derive(Clone, Debug, Serialize, Deserialize, TS, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseWindowComparisonQuery {
    pub resource: PublishedResourceSelector,
    pub baseline: PublishedResourceWindow,
    pub recent: PublishedResourceWindow,
    pub as_of: String,
}

impl WarehouseWindowComparisonQuery {
    /// The baseline's read, then the recent one. Only published query history can say whether a query got slower.
    pub fn windows(&self) -> [WarehouseWindowQuery; 2] {
        [&self.baseline, &self.recent].map(|window| WarehouseWindowQuery {
            resource: self.resource.clone(),
            window: window.clone(),
            as_of: self.as_of.clone(),
            view: WarehouseWindowView::QueryHistory,
            page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
            after: None,
        })
    }

    pub fn validate(&self) -> Result<()> {
        field("baseline", self.baseline.is_valid())?;
        field("recent", self.recent.is_valid())?;
        self.windows().iter().try_for_each(WarehouseWindowQuery::validate)
    }
}

/// The queries of one execution population in both windows, judged by the rule that compares two periods.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowPopulationComparison {
    pub engine: culprit_model::EngineId,
    pub population: CollectedQueryPopulation,
    /// `None` when the two windows can't be compared for this population. `gaps` says why.
    pub queries: Option<Vec<QueryChange>>,
    pub gaps: Vec<CollectedComparisonGap>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseWindowComparison {
    pub request: WarehouseWindowComparisonQuery,
    pub populations: Vec<WindowPopulationComparison>,
    /// What the two reads left out and what couldn't be compared, in words.
    pub qualifications: Vec<String>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowOriginal<Collection> {
    pub original: DiagnosticCaptureRef,
    pub collection: Collection,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WindowNativeClock {
    Interval { from: UtcInstant, until: UtcInstant },
    Observation { from: UtcInstant, until: UtcInstant },
    Unknown,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseWindowGap {
    NoPublishedOriginals,
    /// Nobody looked at the window, and nothing is known to be on its way.
    NoPublishedAnalyses,
    /// Data about the window is there without any analysis of it. Every capture gets one, so it is still to come.
    DataWithoutAnalysis,
    /// Nothing about the window is there, and the newest data of the database is older than its end.
    DataEndsEarlier {
        until: UtcInstant,
    },
    /// The next interval of the query history is about this window, is over and isn't there.
    HistoryNotArrived {
        /// The history that is there ends here.
        until: UtcInstant,
        /// When the next interval is usually there, by the newest ones of this database. `None` if there are too few.
        expected_by: Option<UtcInstant>,
        /// That time had passed when the window was read.
        is_late: bool,
    },
    MorePublishedAnalyses,
    /// The window has so many more cases than this page and the ones before it tell or name.
    MoreCases {
        cases: u32,
    },
    /// The page has this case, but not the newest answer about it.
    UnreadCase {
        case: Box<UnreadCase>,
    },
    /// So many analyses of the window announce more than the warehouse has of them.
    UnreadAnalyses {
        analyses: u32,
    },
    /// The page ends here because one read may not cost more.
    ReadLimitReached,
    PublicationDiscovery {
        gaps: Vec<PublishedResourceGap>,
    },
    OriginalLimit,
    UnsupportedOriginal {
        original: DiagnosticCaptureRef,
    },
    OriginalUnavailable {
        original: DiagnosticCaptureRef,
        gaps: Vec<EvidenceGap>,
    },
    /// Nobody knows for certain when this was measured.
    UnplacedNativeClock {
        original: DiagnosticCaptureRef,
    },
    /// This analysis compares measurements of different times, and each of them says when it was. So nothing is missing.
    AnalysisOfSeveralTimes {
        analysis: DiagnosticCaptureRef,
    },
    /// The warehouse holds this many collected query-history intervals of the window that no published analysis covers.
    UnanalyzedIntervals {
        intervals: u32,
    },
    UnavailableAnalysisInputs {
        analysis: DiagnosticCaptureRef,
    },
    IncompletePublishedAnalysis {
        analysis: DiagnosticCaptureRef,
    },
    /// What is missing from this original, or from the inputs of this analysis, only waits for its publication.
    NotVisibleYet {
        capture: DiagnosticCaptureRef,
    },
    /// So many indexes of the catalog have `?` in place of a column, because the window has no complete read of the
    /// columns of their tables.
    IndexColumnsNotRead {
        indexes: u32,
    },
    /// The answer leaves out so many damaged rows of the archive.
    DamagedRows {
        damaged: DamagedRows,
    },
    /// Some troubles of this server are only in its log, and this window has nothing of the log.
    LogNotRead {
        server: SharedResourceIdentity,
        only_there: LocalizedText,
        /// What was in the log, if somebody read it.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        left_out: Option<LeftOutEntries>,
    },
    /// This window has only a part of what the log of this server says.
    LogEntriesMissing {
        server: SharedResourceIdentity,
        left_out: LeftOutEntries,
    },
}

/// Entries of a server's log that no read could use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct LeftOutEntries {
    pub files: UnreadFiles,
    /// Other reads of this window left out more than these.
    pub has_more: bool,
}

impl LeftOutEntries {
    fn message(&self) -> Message {
        let entries = self.files.message();
        match self.has_more {
            true => Message::append_paragraph(entries, message!("window.reader.more_log_entries")),
            false => entries,
        }
    }
}

/// A case whose newest answer this page can't show. Whoever reads the page still learns which one it is, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct UnreadCase {
    pub kind: DerivedAnswerKind,
    pub case_id: String,
    /// `None` if not even its analysis was there.
    pub title: Option<String>,
    pub seen_from: UtcInstant,
    pub seen_until: UtcInstant,
    pub reason: UnreadReason,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum UnreadReason {
    /// One read may not cost more.
    NoRoom,
    /// What is missing only waits for its publication.
    NotVisibleYet,
    /// The archive lacks something that the answer rests on.
    Unavailable { gaps: Vec<EvidenceGap> },
    /// What the archive has of it is damaged or contradicts itself.
    Damaged,
}

impl UnreadReason {
    pub fn of(gaps: &[EvidenceGap]) -> Self {
        if gaps.iter().all(|gap| gap.reason == EvidenceGapReason::Damaged) {
            return Self::Damaged;
        }
        match EvidenceGap::not_visible_yet(gaps) {
            true => Self::NotVisibleYet,
            false => Self::Unavailable { gaps: gaps.to_vec() },
        }
    }
}

impl UnreadCase {
    fn explanation(&self) -> String {
        let named = || MessageValue::keyword(if self.title.is_some() { "yes" } else { "no" });
        let title = || MessageValue::name(self.title.as_deref().unwrap_or_default());
        let id = || MessageValue::name(&self.case_id);
        let at = || MessageValue::Timestamp(self.seen_until.to_string());
        let said = match &self.reason {
            UnreadReason::NoRoom => {
                message!("window.reader.unread_case.no_room", named = named(), title = title(), id = id(), at = at())
            }
            UnreadReason::NotVisibleYet => {
                message!("window.reader.unread_case.waiting", named = named(), title = title(), id = id(), at = at())
            }
            UnreadReason::Unavailable { .. } => {
                message!("window.reader.unread_case.missing", named = named(), title = title(), id = id(), at = at())
            }
            UnreadReason::Damaged => {
                message!("window.reader.unread_case.damaged", named = named(), title = title(), id = id(), at = at())
            }
        };
        said.render()
    }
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
    /// What is wrong in this window, the worst first, from the incidents and the findings below.
    pub answers: RankedAnswers,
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

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowActivityPoint<Blocking> {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub active_sessions: u32,
    pub blocked_sessions: u32,
    pub idle_in_transaction_sessions: u32,
    pub waiting_on_lock_sessions: u32,
    pub max_elapsed_ms: Option<u64>,
    pub max_wait_ms: Option<u64>,
    pub max_transaction_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub blocking: Option<Blocking>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowWaitDelta {
    pub category: String,
    pub wait_type: Option<String>,
    pub wait_ms: f64,
    pub signal_wait_ms: f64,
    pub waiting_tasks: f64,
    pub max_wait_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowWaitInterval {
    pub baseline: DiagnosticCaptureRef,
    pub current: DiagnosticCaptureRef,
    pub from: UtcInstant,
    pub until: UtcInstant,
    pub scope: culprit_model::MeasurementScope,
    pub read_complete: bool,
    pub waits: Vec<WindowWaitDelta>,
}

/// Whether something that went on from the first to the second time belongs to a window. An hour that ended when the window
/// begins belongs to the one before, and a single moment to the window that begins with it.
pub fn is_in_window<T: Ord>([from, until]: [&T; 2], [window_from, window_until]: [&T; 2]) -> bool {
    from < window_until && (until > window_from || from >= window_from)
}

impl WindowNativeClock {
    /// Bounds supplied by the existing authenticated source, preserving their clock basis.
    pub fn from_bounds(from: &str, until: &str, interval: bool) -> Self {
        match (UtcInstant::parse(from), UtcInstant::parse(until)) {
            (Ok(from), Ok(until)) if interval => Self::Interval { from, until },
            (Ok(from), Ok(until)) => Self::Observation { from, until },
            _ => Self::Unknown,
        }
    }

    pub fn overlaps(&self, window: &PublishedResourceWindow) -> Result<Option<bool>> {
        let (from, until) = match self {
            Self::Interval { from, until } | Self::Observation { from, until } => (from.datetime(), until.datetime()),
            Self::Unknown => return Ok(None),
        };
        let parse =
            |value: &str| culprit_model::parse_zero_offset(value).map_err(|_| DeliveryProblem::Integrity.error());
        let (start, end) = (parse(&window.from)?, parse(&window.until)?);
        if from > until || start >= end {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(Some(is_in_window([&from, &until], [&start, &end])))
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
            Self::DataWithoutAnalysis => culprit_model::t!("window.reader.data_without_analysis"),
            Self::DataEndsEarlier { until } => {
                culprit_model::t!("window.reader.data_ends_earlier", until = short_when(until.as_str()))
            }
            Self::HistoryNotArrived { until, expected_by, is_late } => {
                let until = short_when(until.as_str());
                match expected_by.as_ref().map(|expected| short_when(expected.as_str())) {
                    None => culprit_model::t!("window.reader.history_missing", until = until),
                    Some(expected) if *is_late => {
                        culprit_model::t!("window.reader.history_late", until = until, expected = expected)
                    }
                    Some(expected) => {
                        culprit_model::t!("window.reader.history_expected", until = until, expected = expected)
                    }
                }
            }
            Self::MorePublishedAnalyses => culprit_model::t!("window.reader.more"),
            Self::MoreCases { cases } => {
                let count = culprit_model::format::count(f64::from(*cases));
                culprit_model::t!("window.reader.more_cases", n = *cases, count = count)
            }
            Self::UnreadCase { case } => case.explanation(),
            Self::UnreadAnalyses { analyses } => {
                let count = culprit_model::format::count(f64::from(*analyses));
                culprit_model::t!("window.reader.unread_analyses", n = *analyses, count = count)
            }
            Self::ReadLimitReached => culprit_model::t!("window.reader.read_limit"),
            Self::PublicationDiscovery { gaps }
                if gaps.iter().all(|gap| *gap == PublishedResourceGap::NotPublished) =>
            {
                culprit_model::t!("window.reader.not_visible_yet")
            }
            Self::PublicationDiscovery { .. } => culprit_model::t!("window.reader.discovery_gap"),
            Self::OriginalLimit => culprit_model::t!("window.reader.original_limit"),
            Self::UnsupportedOriginal { .. } => culprit_model::t!("window.reader.unsupported"),
            Self::OriginalUnavailable { .. } => culprit_model::t!("window.reader.unavailable"),
            Self::UnplacedNativeClock { .. } => culprit_model::t!("window.reader.unplaced"),
            Self::AnalysisOfSeveralTimes { .. } => culprit_model::t!("window.reader.several_times"),
            Self::UnanalyzedIntervals { intervals } => {
                let intervals = culprit_model::format::count(f64::from(*intervals));
                culprit_model::t!("window.reader.unanalyzed", intervals = intervals)
            }
            Self::UnavailableAnalysisInputs { .. } => culprit_model::t!("window.reader.unavailable_inputs"),
            Self::IncompletePublishedAnalysis { .. } => culprit_model::t!("window.reader.incomplete"),
            Self::NotVisibleYet { .. } => culprit_model::t!("window.reader.not_visible_yet"),
            Self::IndexColumnsNotRead { indexes } => {
                let count = culprit_model::format::count(f64::from(*indexes));
                culprit_model::t!("window.reader.index_columns_not_read", n = *indexes, count = count)
            }
            Self::DamagedRows { damaged } => damaged.explanation(),
            Self::LogNotRead { server, only_there, left_out } => {
                let why = left_out.iter().map(LeftOutEntries::message).chain([only_there.message()]);
                culprit_model::t!(
                    "window.reader.log_not_read",
                    server = server.native.id.as_str(),
                    only_there = Message::paragraph(why.collect()).render()
                )
            }
            Self::LogEntriesMissing { server, left_out } => {
                culprit_model::t!(
                    "window.reader.log_entries_missing",
                    server = server.native.id.as_str(),
                    left_out = left_out.message().render()
                )
            }
        }
    }
}

pub const MAX_COLLECTED_WINDOW_INPUTS: usize = 512;
pub const MAX_COLLECTED_WINDOW_ROWS: usize = 100_000;
pub const MAX_COLLECTED_WINDOW_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// One already-authenticated Observation header, retaining its independent native clock.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowOriginalTime {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
}
#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WindowRowTime {
    /// Only the row's exact Observation inputs; catalog/as-of parents are not execution clocks.
    Originals {
        inputs: Vec<WindowOriginalTime>,
    },
    /// The typed event's own UTC clock. Source and uncertain after/until bounds remain on the change.
    /// This is not a native execution clock or a claim that the change caused a nearby symptom.
    RecordedChange {
        at: String,
        after: Option<String>,
        until: Option<String>,
    },
    Unknown,
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowRowPlacement {
    pub time: WindowRowTime,
    /// None means an original clock is unknown. False is a qualified clock outside this window.
    /// Overlap selects candidates only and never establishes causality, current health or ownership.
    pub overlaps_window: Option<bool>,
    pub read_complete: bool,
    /// Rendered from this placement. The text never establishes evidence or admission.
    pub qualification: String,
}

#[derive(Clone, Debug, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WindowPublishedRules {
    MatchesCurrentBuiltin,
    /// A custom/newer/older policy is distinct. Its lexical version is not a freshness order.
    OtherRules {
        expected: String,
    },
}

impl WindowRowPlacement {
    pub fn explanation(&self) -> String {
        if !self.read_complete {
            return culprit_model::t!("window.reader.row_incomplete");
        }
        match self.overlaps_window {
            Some(true) => culprit_model::t!("window.reader.row_selected"),
            Some(false) => culprit_model::t!("window.reader.row_outside"),
            None => culprit_model::t!("window.reader.row_unplaced"),
        }
    }
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowReplicationPoint {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub report: crate::reports::replication_report::ReplicationReport,
}

/// One capture that its engine explains with a report of its own.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowEngineReport<Report> {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub report: Report,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WindowMemoryGrantKind {
    RequestGrants,
    SessionMemory,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowMemoryGrantPoint {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub kind: WindowMemoryGrantKind,
    pub report: culprit_model::reports::memory_participants::MemoryParticipantsReport,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WindowJobsPoint {
    pub original: DiagnosticCaptureRef,
    pub native_clock: WindowNativeClock,
    pub read_complete: bool,
    pub section: culprit_model::JobsSection<culprit_model::JobEntryRow>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two windows side by side have each case once, and none is in neither.
    #[test]
    fn what_ended_when_the_window_begins_belongs_to_the_one_before() {
        let is_in = |from: u8, until: u8| is_in_window([&from, &until], [&10, &20]);
        assert!(is_in(12, 15) && is_in(5, 15) && is_in(15, 25) && is_in(5, 25));
        assert!(!is_in(5, 9) && !is_in(5, 10) && is_in(5, 11));
        assert!(is_in(10, 10), "a moment belongs to the window that begins with it");
        assert!(is_in(19, 19) && !is_in(20, 20) && !is_in(20, 25));
    }

    /// Somebody who waits for a case that isn't visible yet will see it. For a damaged one, waiting is of no use.
    #[test]
    fn a_case_is_damaged_only_if_nothing_else_keeps_it_from_being_read() {
        use EvidenceGapReason::{Damaged, NotPublished};
        let of = |reasons: &[EvidenceGapReason]| {
            let gap = |reason: &EvidenceGapReason| EvidenceGap {
                stream: None,
                batch_id: None,
                row_ordinal: None,
                reason: *reason,
            };
            UnreadReason::of(&reasons.iter().map(gap).collect::<Vec<_>>())
        };
        assert!(matches!(of(&[Damaged, Damaged]), UnreadReason::Damaged));
        assert!(matches!(of(&[NotPublished]), UnreadReason::NotVisibleYet));
        assert!(matches!(of(&[Damaged, NotPublished]), UnreadReason::Unavailable { gaps } if gaps.len() == 2));
    }
}
