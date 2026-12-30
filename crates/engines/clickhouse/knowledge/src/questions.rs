//! What ClickHouse is asked about a case.
use crate::{
    evidence::ClickHouseIncident,
    reads::{Recipe, recipes},
};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SentByRead, SharedTrigger};

/// The log of finished queries has the statements behind it.
pub(crate) const RECORDED_EXECUTION: Asks = Asks::Reads(&["clickhouse.recorded-execution"]);

pub(crate) const NODE_HEALTH: &[Opener] = &[Opener::Read("clickhouse.node-health", First::Sorted("minute DESC"))];
pub(crate) const OPERATIONAL: &[Opener] = &[Opener::Read(
    "clickhouse.operational",
    First::Anywhere(
        "The oldest mutations and the oldest entries of the replication queue come first, so a newer one that fails can be missing.",
    ),
)];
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
    sent: || {
        let sent = |read: Recipe| SentByRead { id: read.id, statements: read.templates().map(str::to_owned).collect() };
        Ok(recipes().map(sent).collect())
    },
};
