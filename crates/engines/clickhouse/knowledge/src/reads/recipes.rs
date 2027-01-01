use culprit_model::{Error, ErrorCode, SourceFailure, StateSourceCoverage, coverage::SourcePart, error::DeclaredRight};
use culprit_protocol::declared_reads::version_of_group;
use culprit_protocol::recipes::{DeclaredReads, rights_among};
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown, activity::MOST_SESSIONS};

use super::{
    Activity, DeclaredRead, Read, SAVED_READS, SavedRead,
    catalog::{Columns, Tables},
    declaration::{Approval, MEASURED, Turn},
    node_minutes::NodeMinutes,
    plan_comparison::PlanComparison,
    query_log::WorkloadLog,
    reach::{passed_limit, waited_for_a_table},
    shown,
};

use crate::evidence::ClickHousePressureMetric;

pub(super) mod rights;

pub const HISTORY_MINUTES: u32 = 15;
// Initial, post-read and final same-session verification all consume a query.
pub const IDENTITY_READS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipeKind {
    Operational,
    RecordedExecution,
    Activity,
    CurrentRequestWork,
    NodeHealth,
}

const RECIPES: &[RecipeKind] = &[
    RecipeKind::Operational,
    RecipeKind::RecordedExecution,
    RecipeKind::Activity,
    RecipeKind::CurrentRequestWork,
    RecipeKind::NodeHealth,
];

pub struct Recipe {
    pub kind: RecipeKind,
    pub id: &'static str,
    pub version: u32,
    pub budget: CollectionBudget,
    /// What its reads cost the server. The collector sends it on its own.
    pub approval: Approval,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
}

impl Recipe {
    pub fn reads(&self) -> Vec<Read> {
        match self.kind {
            RecipeKind::Activity | RecipeKind::CurrentRequestWork => vec![Activity::READ],
            kind => kind.sent().map(|saved| saved.read).collect(),
        }
    }

    /// Include identity probes and all conditional queries this bounded recipe can send.
    pub fn templates(&self) -> impl Iterator<Item = &'static str> {
        // One request that a poll has shown is visible, so only the poll asks who isn't.
        let policy = (self.kind == RecipeKind::Activity).then_some(super::PROCESS_POLICY_SQL);
        let reads = self.reads();
        let statements = reads.clone().into_iter().flat_map(|read| read.statements.iter().copied());
        // An old server gets the second of these instead of the first.
        let hides_rows = reads.iter().any(|read| read.source.needs.iter().any(|need| need.every_row.is_some()));
        let shown = hides_rows.then_some([shown::CHECK_TABLES_SQL, shown::OWN_GRANTS_SQL]).into_iter().flatten();
        std::iter::once(super::IDENTITY_SQL).chain(statements).chain(policy).chain(shown)
    }
}

impl RecipeKind {
    /// Its reads that save their rows, in the order of the table.
    pub(super) fn declared(self) -> impl Iterator<Item = &'static SavedRead> + use<> {
        SAVED_READS.iter().filter(move |saved| saved.asked_for.contains(&self))
    }

    /// Those that a capture sends. The others wait for their approval.
    pub(super) fn sent(self) -> impl Iterator<Item = &'static SavedRead> + use<> {
        self.declared().filter(|saved| saved.approval.servers().is_some())
    }

    /// Those that don't wait for what the others find.
    pub(super) fn sent_first(self) -> impl Iterator<Item = &'static SavedRead> + use<> {
        self.sent().filter(|saved| saved.turn != Turn::Last)
    }
}

/// So many rows it has if each of its lists is as long as it may be.
fn most_rows(kind: RecipeKind) -> u32 {
    kind.sent().map(|saved| saved.read.row_limit).sum()
}

/// So many statements it can need: who the server is, each of its reads, and a shorter time for a log that is too long.
fn most_queries(kind: RecipeKind) -> u32 {
    IDENTITY_READS + kind.sent().count() as u32 + 1
}

pub fn recipes() -> impl ExactSizeIterator<Item = Recipe> {
    RECIPES.iter().map(|&kind| {
        let mut budget = CollectionBudget::default();
        let version = match kind {
            // The same read, alone in both.
            RecipeKind::Activity | RecipeKind::CurrentRequestWork => 1,
            group => version_of_group(group.sent().map(|saved| (saved.read.source.name, saved.version))),
        };
        // A recipe is known as well as the least known of its reads.
        let approval = kind
            .sent()
            .map(|saved| saved.approval)
            .find(|approval| !matches!(approval, Approval::Measured(_)))
            .unwrap_or(MEASURED);
        let (id, rights) = match kind {
            RecipeKind::Operational => {
                // Each list may be as long as its own read allows.
                budget.max_snapshot_rows = most_rows(kind);
                ("clickhouse.operational", rights::of_the_reads(kind))
            }
            RecipeKind::RecordedExecution => {
                // With the default of a minute, no collector would find room for this between two polls.
                budget.total_timeout_ms = 15_000;
                // Nobody asks about old parts and about an earlier execution at once.
                budget.max_queries = most_queries(kind) - 1;
                budget.max_snapshot_rows = most_rows(kind) - PlanComparison::READ.row_limit;
                ("clickhouse.recorded-execution", rights::of_the_reads(kind))
            }
            RecipeKind::Activity => {
                // Within the limits of a poll that looks for incidents each minute.
                budget.statement_timeout_ms = 1_000;
                budget.total_timeout_ms = 5_000;
                budget.max_queries = IDENTITY_READS + 2;
                budget.max_snapshot_rows = MOST_SESSIONS;
                ("clickhouse.activity", rights::PROCESSES)
            }
            RecipeKind::CurrentRequestWork => {
                // The same read as the poll, for one request.
                budget.statement_timeout_ms = 1_000;
                budget.total_timeout_ms = 5_000;
                budget.max_queries = IDENTITY_READS + 1;
                budget.max_snapshot_rows = 1;
                ("clickhouse.current-request-work", rights::PROCESSES)
            }
            RecipeKind::NodeHealth => {
                budget.max_queries = most_queries(kind);
                let minutes = HISTORY_MINUTES + ClickHousePressureMetric::ALL.len() as u32;
                budget.max_snapshot_rows = most_rows(kind) - NodeMinutes::READ.row_limit + minutes;
                ("clickhouse.node-health", rights::of_the_reads(kind))
            }
        };
        Recipe { kind, id, version, budget, approval, rights }
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Observed {
        records: u32,
        /// Why it isn't all that there is.
        part: Option<SourcePart>,
    },
    /// A limit kept it from being asked, or from answering.
    Skipped(CollectionStop),
    /// The transport has already confirmed that no native operation is still running.
    Refused(SourceFailure),
}

impl Availability {
    pub fn settled_failure(shutdown: SourceShutdown, error: &Error, read: &Read) -> Option<Self> {
        if shutdown != SourceShutdown::Quiescent {
            return None;
        }
        let limit = passed_limit(error).or_else(|| waited_for_a_table(error).then_some(CollectionStop::TimedOut));
        if let Some(limit) = limit {
            return Some(Self::Skipped(limit));
        }
        if error.detail.is_some() {
            return None;
        }
        matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::QueryFailed | ErrorCode::Unsupported)
            .then(|| Self::Refused(SourceFailure::of(error, read.source.needs)))
    }

    pub fn coverage(&self, read: &Read) -> StateSourceCoverage {
        let source = read.source.name.into();
        match self {
            Self::Observed { records, part } => {
                StateSourceCoverage::collected(source, *records).with_part(part.clone())
            }
            Self::Skipped(stop) => StateSourceCoverage::unavailable(source, stop.error().code, Some(*stop)),
            Self::Refused(failure) => StateSourceCoverage::unavailable(source, failure.clone(), None),
        }
    }

    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Observed { part: None, .. })
    }
}

/// The archive can recover storage latency from node minutes alongside the catalog and workload.
const ARCHIVE: ArchiveSources = ArchiveSources {
    scan: &[],
    independent: &[],
    additional: &[
        Tables::READ.source.name,
        Columns::READ.source.name,
        WorkloadLog::READ.source.name,
        super::DISK_TIMINGS.name,
    ],
};

/// Node health is not a shared-resource opt-in.
pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: super::SOURCES,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &[],
    retained_plans: None,
    query_history: None,
    optional: OptionalSources::NONE,
    in_app: &[],
};

/// What a host registers for ClickHouse.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: super::SOURCES,
    rights: |recipe| rights_among(recipes().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
