//! What ClickHouse is asked about a case.
use crate::evidence::ClickHouseIncident;
use culprit_protocol::recipes::{Asks, Questions, SharedTrigger};

/// The log of finished queries has the statements behind it.
pub(crate) const RECORDED_EXECUTION: Asks = Asks::Reads(&["clickhouse.recorded-execution"]);

/// What a host registers for ClickHouse.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LongRequest => Asks::Reads(&["clickhouse.current-request-work"]),
        SharedTrigger::LockWait | SharedTrigger::Deadlock => {
            Asks::Nothing { reason: "ClickHouse has no row locks, and its poll shows no lock waits." }
        }
        SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "ClickHouse doesn't show that a query waits for its client." }
        }
        SharedTrigger::LoggedFailure => Asks::Nothing {
            reason: "ClickHouse says in its query log which query failed, and Culprit reads no other log.",
        },
        SharedTrigger::HeavyStatement => Asks::OwnReport,
        SharedTrigger::FailingStatement => {
            Asks::Nothing { reason: "ClickHouse's query log opens these cases itself, and says why each run failed." }
        }
    },
    own: &[ClickHouseIncident::ASKS],
    unasked: &[],
};
