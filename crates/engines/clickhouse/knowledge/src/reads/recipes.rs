use culprit_model::{Error, ErrorCode, SourceFailure, StateSourceCoverage, coverage::SourcePart, error::DeclaredRight};
use culprit_protocol::recipes::{DeclaredReads, rights_among};
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown, activity::MOST_SESSIONS};

use super::{
    Activity, DeclaredRead, NodeStatements, READS, Read, RunningStatements, Use,
    reach::{passed_limit, waited_for_a_table},
    shown,
};

pub(super) mod rights;

pub const HISTORY_MINUTES: u32 = 15;
pub const MAX_ROWS_PER_SOURCE: u32 = 128;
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

/// Whether anybody can look up what a recipe costs its server. The collector approves all of them itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cost {
    /// `measured_cost/` has the numbers, and no statement took longer there than it may.
    Measured,
    /// It was approved before anybody asked for that. With the reason. `dev/budgets.py` counts these, and they only get fewer.
    ApprovedUnmeasured(&'static str),
}

pub struct Recipe {
    pub kind: RecipeKind,
    pub id: &'static str,
    pub version: u32,
    pub budget: CollectionBudget,
    pub cost: Cost,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
}

impl Recipe {
    pub fn reads(&self) -> impl ExactSizeIterator<Item = &'static Read> + use<> {
        if matches!(self.kind, RecipeKind::Activity | RecipeKind::CurrentRequestWork) {
            return vec![&Activity::READ].into_iter();
        }
        let mut reads: Vec<_> = READS
            .iter()
            .filter(|read| match self.kind {
                RecipeKind::Operational => is_operational(read),
                RecipeKind::RecordedExecution => read.usage == Use::Recorded,
                RecipeKind::Activity | RecipeKind::CurrentRequestWork => false,
                RecipeKind::NodeHealth => {
                    matches!(read.usage, Use::NodeHealth | Use::OperationalAndNode(_) | Use::NodeTrouble)
                }
            })
            .collect();
        if self.kind == RecipeKind::Operational {
            reads.sort_by_key(|read| health_order(read).unwrap_or(u8::MAX));
        }
        reads.into_iter()
    }

    /// Include identity probes and all conditional queries this bounded recipe can send.
    pub fn templates(&self) -> impl Iterator<Item = &'static str> {
        // One request that a poll has shown is visible, so only the poll asks who isn't.
        let policy = (self.kind == RecipeKind::Activity).then_some(super::PROCESS_POLICY_SQL);
        let reads = self.reads().flat_map(|read| read.statements.iter().copied());
        // An old server gets the second of these instead of the first.
        let hides_rows = self.reads().any(|read| read.source.needs.iter().any(|need| need.every_row.is_some()));
        let shown = hides_rows.then_some([shown::CHECK_TABLES_SQL, shown::OWN_GRANTS_SQL]).into_iter().flatten();
        std::iter::once(super::IDENTITY_SQL).chain(reads).chain(policy).chain(shown)
    }
}

fn is_operational(read: &Read) -> bool {
    health_order(read).is_some() || matches!(read.usage, Use::QueryFamilies | Use::OperationalTrouble)
}

fn health_order(read: &Read) -> Option<u8> {
    match read.usage {
        Use::Operational(rank) | Use::OperationalAndNode(rank) => Some(rank),
        _ => None,
    }
}

/// Keep the old scan and baseline-health query order, even under a tight budget. The baseline
/// reserves a separate final query for families, which use the workload decoder.
pub fn scan_health_reads() -> impl ExactSizeIterator<Item = &'static Read> {
    let mut reads: Vec<_> = READS.iter().filter_map(|read| health_order(read).map(|rank| (rank, read))).collect();
    reads.sort_by_key(|(rank, _)| *rank);
    reads.into_iter().map(|(_, read)| read)
}

pub fn recipes() -> impl ExactSizeIterator<Item = Recipe> {
    RECIPES.iter().map(|&kind| {
        let mut budget = CollectionBudget::default();
        let (id, version, cost, rights) = match kind {
            RecipeKind::Operational => {
                // Each list may be as long as its own read allows.
                budget.max_snapshot_rows =
                    READS.iter().filter(|read| is_operational(read)).map(|read| read.row_limit).sum();
                let cost = Cost::ApprovedUnmeasured(
                    "on a large server its list of statements took 0.5 to 0.6 seconds alone and up to 1.5 beside load. \
                     A poll every five minutes needed 1.1 to 2.4 seconds of processor time there",
                );
                ("clickhouse.operational", 8, cost, rights::HEALTH)
            }
            RecipeKind::RecordedExecution => {
                // With the default of a minute, no collector would find room for this between two polls.
                budget.total_timeout_ms = 15_000;
                budget.max_queries = IDENTITY_READS + 5;
                budget.max_snapshot_rows = 1 + 2 * MAX_ROWS_PER_SOURCE + super::MAX_RETENTION_PARTS;
                ("clickhouse.recorded-execution", 7, Cost::Measured, rights::RECORDED_EXECUTION)
            }
            RecipeKind::Activity => {
                // Within the limits of a poll that looks for incidents each minute.
                budget.statement_timeout_ms = 1_000;
                budget.total_timeout_ms = 5_000;
                budget.max_queries = IDENTITY_READS + 2;
                budget.max_snapshot_rows = MOST_SESSIONS;
                ("clickhouse.activity", 1, Cost::Measured, rights::PROCESSES)
            }
            RecipeKind::CurrentRequestWork => {
                // The same read as the poll, for one request.
                budget.statement_timeout_ms = 1_000;
                budget.total_timeout_ms = 5_000;
                budget.max_queries = IDENTITY_READS + 1;
                budget.max_snapshot_rows = 1;
                ("clickhouse.current-request-work", 1, Cost::Measured, rights::PROCESSES)
            }
            RecipeKind::NodeHealth => {
                // In a trouble also the statements that ended and those that run. The log can need a second, shorter try.
                budget.max_queries = IDENTITY_READS + 5;
                budget.max_snapshot_rows =
                    HISTORY_MINUTES + 4 + NodeStatements::READ.row_limit + RunningStatements::READ.row_limit;
                ("clickhouse.node-health", 3, Cost::Measured, rights::NODE_HEALTH)
            }
        };
        Recipe { kind, id, version, budget, cost, rights }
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
        super::source_id::TABLES,
        super::source_id::COLUMNS,
        super::source_id::WORKLOAD,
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
