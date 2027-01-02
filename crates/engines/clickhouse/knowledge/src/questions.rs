//! What ClickHouse is asked about a case.
use crate::{
    evidence::ClickHouseIncident,
    reads::{Recipe, recipes},
};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SentByRead, SharedTrigger};

/// The log of finished queries has the statements behind it.
pub(crate) const RECORDED_EXECUTION: Asks = Asks::Reads(&["clickhouse.recorded-execution"]);

pub(crate) const NODE_HEALTH: &[Opener] = &[Opener::Read("clickhouse.node-health", First::Sorted("minute DESC"))];

/// The read of a database's system tables has a list for each of these, and each list begins with what is in trouble.
const fn operational(order: &'static str) -> Opener {
    Opener::Read("clickhouse.operational", First::Sorted(order))
}
pub(crate) const MUTATIONS: &[Opener] = &[operational("notEmpty(latest_failed_part) DESC")];
pub(crate) const REPLICAS: &[Opener] = &[operational("is_readonly DESC, absolute_delay DESC")];
pub(crate) const REPLICATION_TASKS: &[Opener] = &[operational("has_exception DESC")];
pub(crate) const DISTRIBUTED_QUEUES: &[Opener] = &[operational("is_blocked DESC")];
pub(crate) const ASYNC_INSERTS: &[Opener] = &[operational("status != 'Ok' DESC")];
pub(crate) const VIEWS: &[Opener] = &[operational("exception_code != 0 DESC, view_duration_ms DESC")];
pub(crate) const SLOWER_QUERIES: &[Opener] =
    &[operational("(recent_ms / recent_runs - earlier_ms / earlier_runs) * recent_runs DESC")];
pub(crate) const FAILED_QUERIES: &[Opener] = &[operational("place, enough DESC, failures DESC")];
pub(crate) const WAITING_QUERIES: &[Opener] = &[operational("query_duration_ms DESC")];
const HEAVY_STATEMENTS: &[Opener] = &[operational("least( row_number() OVER (ORDER BY elapsed_ms DESC, hash)")];
const IN_THE_QUERY_LOG: &[Opener] =
    &[Opener::Nothing { reason: "ClickHouse's query log says for each kind of failure which runs had it." }];

/// What a host registers for ClickHouse.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LongRequest => CaseReads {
            opened_by: &[Opener::Read("clickhouse.activity", First::Sorted("elapsed DESC"))],
            asks: Asks::Reads(&["clickhouse.current-request-work"]),
        },
        SharedTrigger::LockWait | SharedTrigger::Deadlock => CaseReads {
            opened_by: &[Opener::Nothing { reason: "ClickHouse has no row locks." }],
            asks: Asks::Nothing { reason: "ClickHouse has no row locks, and its poll shows no lock waits." },
        },
        SharedTrigger::ClientWait => CaseReads {
            opened_by: &[Opener::Nothing { reason: "ClickHouse doesn't show that a query waits for its client." }],
            asks: Asks::Nothing { reason: "ClickHouse doesn't show that a query waits for its client." },
        },
        SharedTrigger::LoggedFailure => CaseReads {
            opened_by: IN_THE_QUERY_LOG,
            asks: Asks::Nothing {
                reason: "ClickHouse says in its query log which query failed, and Culprit reads no other log.",
            },
        },
        SharedTrigger::HeavyStatement => CaseReads { opened_by: HEAVY_STATEMENTS, asks: Asks::OwnReport },
        SharedTrigger::FailingStatement => CaseReads {
            opened_by: IN_THE_QUERY_LOG,
            asks: Asks::Nothing {
                reason: "ClickHouse's query log opens these cases itself, and says why each run failed.",
            },
        },
    },
    own: &[ClickHouseIncident::CASES],
    unasked: &[],
    sent: || {
        let sent = |read: Recipe| SentByRead { id: read.id, statements: read.templates().map(str::to_owned).collect() };
        Ok(recipes().map(sent).collect())
    },
};
