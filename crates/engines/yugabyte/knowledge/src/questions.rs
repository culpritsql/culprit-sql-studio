//! What YugabyteDB is asked about a case, and which of its reads no case asks for.
use crate::diagnostic_incident::YugabyteDiagnosticIncident;
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SharedTrigger};

/// A session that waits for a row shows `RPCWait` here and never `Lock`. So it counts as one that runs something, and of those the
/// oldest come first.
const POLL: &[Opener] = &[Opener::Read(
    "yugabyte.activity",
    First::Sorted(
        "CASE WHEN wait_event_type='Lock' THEN 0 WHEN state IN ('idle in transaction','idle in transaction (aborted)') THEN 1 WHEN state IN ('active','fastpath function call') THEN 2",
    ),
)];
const NO_LOG: &[Opener] = &[Opener::Nothing { reason: "Culprit doesn't read the log of a YugabyteDB node." }];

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
            opened_by: &[Opener::Nothing {
                reason: "Culprit doesn't recognise in YugabyteDB's poll who waits for a client.",
            }],
            asks: Asks::Nothing { reason: "Culprit doesn't recognise in YugabyteDB's poll who waits for a client." },
        },
        SharedTrigger::Deadlock => CaseReads { opened_by: NO_LOG, asks: Asks::OwnReport },
        SharedTrigger::LoggedFailure => CaseReads {
            opened_by: NO_LOG,
            asks: Asks::Nothing { reason: "Culprit doesn't read the log of a YugabyteDB node." },
        },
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
    unasked: &[
        (
            "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.",
            &["yugabyte.maintenance-progress", "yugabyte.statement-definitions", "yugabyte.retained-plans"],
        ),
        (
            "Only a scan compares the schema.",
            &[
                "yugabyte.columns",
                "yugabyte.foreign-keys",
                "yugabyte.check-constraints",
                "yugabyte.objects",
                "yugabyte.triggers",
                "yugabyte.partitions",
                "yugabyte.statistics",
            ],
        ),
    ],
    sent: crate::reads::recipes::sent,
};
