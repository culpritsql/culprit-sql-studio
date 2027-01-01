//! What YugabyteDB is asked about a case, and which of its reads no case asks for.
use crate::{
    diagnostic_incident::YugabyteDiagnosticIncident,
    family::declared::{count_unasked, unasked},
    reads::{DECLARED, PRODUCT},
};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SharedTrigger};

/// A session that waits for a row shows `RPCWait` here and never `Lock`. So it counts as one that runs something, and of those the
/// oldest come first.
const POLL: &[Opener] = &[Opener::Read(
    "yugabyte.activity",
    First::Sorted(
        "CASE WHEN wait_event_type='Lock' THEN 0 WHEN state IN ('idle in transaction','idle in transaction (aborted)') THEN 1 WHEN state IN ('active','fastpath function call') THEN 2",
    ),
)];

/// What a host registers for YugabyteDB.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        // A poll that sees a long wait for a lock asks the cluster itself who holds it.
        SharedTrigger::LockWait => CaseReads { opened_by: POLL, asks: Asks::OwnReport },
        SharedTrigger::LongRequest => CaseReads {
            opened_by: POLL,
            asks: Asks::Nothing { reason: "Culprit has no read for the work of one running request yet." },
        },
        SharedTrigger::ClientWait => CaseReads {
            opened_by: POLL,
            asks: Asks::Nothing { reason: "Culprit has no read for the work of one running request yet." },
        },
        SharedTrigger::Deadlock => CaseReads {
            opened_by: &[Opener::Nothing {
                reason: "YugabyteDB writes a deadlock only into its log, where it is a logged failure.",
            }],
            asks: Asks::OwnReport,
        },
        SharedTrigger::LoggedFailure => CaseReads { opened_by: &[Opener::LogFile], asks: Asks::OwnReport },
        SharedTrigger::HeavyStatement => CaseReads {
            opened_by: &[Opener::Read("yugabyte.statement-counters", First::Picked("WHERE s.dbid="))],
            asks: Asks::OwnReport,
        },
        SharedTrigger::FailingStatement => CaseReads {
            opened_by: &[Opener::Nothing { reason: "YugabyteDB doesn't count the failed runs of a statement." }],
            asks: Asks::Nothing { reason: "YugabyteDB doesn't count the failed runs of a statement." },
        },
    },
    own: &[YugabyteDiagnosticIncident::CASES],
    unasked: &unasked::<_, { count_unasked(DECLARED) }>(DECLARED),
    sent: || Ok(PRODUCT.sent(DECLARED)),
};
