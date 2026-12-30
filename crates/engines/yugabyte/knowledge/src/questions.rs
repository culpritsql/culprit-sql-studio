//! What YugabyteDB is asked about a case, and which of its reads no case asks for.
use crate::diagnostic_incident::YugabyteDiagnosticIncident;
use culprit_protocol::recipes::{Asks, First, Opener, Questions, SharedTrigger};

/// What a host registers for YugabyteDB.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LongRequest | SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "Culprit has no read for the work of one running request yet." }
        }
        // A poll that sees a long wait for a lock asks the cluster itself who holds it.
        SharedTrigger::LockWait | SharedTrigger::Deadlock | SharedTrigger::HeavyStatement => Asks::OwnReport,
        SharedTrigger::LoggedFailure => Asks::Nothing { reason: "Culprit doesn't read the log of a YugabyteDB node." },
        SharedTrigger::FailingStatement => {
            Asks::Nothing { reason: "YugabyteDB doesn't count the failed runs of a statement." }
        }
    },
    own: &[YugabyteDiagnosticIncident::ASKS],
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
    opened_by: &[
        (
            Opener::Read("yugabyte.activity", First::Sorted("CASE WHEN wait_event_type='Lock' THEN 0")),
            &["LockWait", "LongRequest", "ClientWait"],
        ),
        (Opener::Read("yugabyte.statement-counters", First::Picked("WHERE s.dbid=")), &["HeavyStatement"]),
        (Opener::Read("yugabyte.operational", First::Sorted("sample_time DESC")), &["YsqlStorageWait"]),
        (
            Opener::Read(
                "yugabyte.operational",
                First::Sorted("CASE WHEN (metrics->>'tserver_root_memory_consumption')"),
            ),
            &["TserverMemoryLimit"],
        ),
        (
            Opener::Read("yugabyte.operational", First::Sorted("query_end_time DESC")),
            &["TempFileLimit", "YsqlTermination"],
        ),
        (
            Opener::Nothing { reason: "Culprit doesn't read the log of a YugabyteDB node." },
            &["Deadlock", "LoggedFailure"],
        ),
        (Opener::Nothing { reason: "YugabyteDB doesn't count the failed runs of a statement." }, &["FailingStatement"]),
    ],
    statements: crate::reads::recipes::every_statement,
};
