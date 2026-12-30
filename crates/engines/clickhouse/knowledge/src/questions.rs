//! What ClickHouse is asked about a case.
use crate::{evidence::ClickHouseIncident, reads::recipes};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SharedTrigger};

/// The log of finished queries has the statements behind it.
pub(crate) const RECORDED_EXECUTION: Asks = Asks::Reads(&["clickhouse.recorded-execution"]);

pub(crate) const NODE_HEALTH: &[Opener] =
    &[Opener::Read("clickhouse.node-health", First::Anywhere("Nobody has looked yet at which rows a cut list keeps."))];
pub(crate) const OPERATIONAL: &[Opener] = &[Opener::Read(
    "clickhouse.operational",
    First::Anywhere("Mutations and the replication queue are cut by the names of their tables."),
)];
const IN_THE_QUERY_LOG: &[Opener] =
    &[Opener::Nothing { reason: "ClickHouse's query log says for each kind of failure which runs had it." }];

/// What a host registers for ClickHouse.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LongRequest => CaseReads {
            opened_by: &[Opener::Read(
                "clickhouse.activity",
                First::Anywhere("Nobody has looked yet at which rows a cut list keeps."),
            )],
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
        SharedTrigger::HeavyStatement => CaseReads { opened_by: OPERATIONAL, asks: Asks::OwnReport },
        SharedTrigger::FailingStatement => CaseReads {
            opened_by: IN_THE_QUERY_LOG,
            asks: Asks::Nothing {
                reason: "ClickHouse's query log opens these cases itself, and says why each run failed.",
            },
        },
    },
    own: &[ClickHouseIncident::CASES],
    unasked: &[],
    statements: |recipe| {
        let read = recipes().filter(|read| read.id == recipe);
        Ok(read.flat_map(|read| read.templates().map(str::to_owned).collect::<Vec<_>>()).collect())
    },
};
