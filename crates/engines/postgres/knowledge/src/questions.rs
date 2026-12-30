//! What PostgreSQL is asked about a case, and which of its reads no case asks for.
use crate::{diagnostic_incident::PostgresDiagnosticIncident, diagnostic_signal::PostgresDiagnosticSignal};
use culprit_protocol::recipes::{Asks, Opener, Questions, SharedTrigger};

/// What a host registers for PostgreSQL.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["postgres.blocking"]),
        SharedTrigger::LongRequest => {
            Asks::Reads(&["postgres.current-request-work", "postgres.readable-secondary-recovery"])
        }
        SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "PostgreSQL shows no memory or rows of a request that waits for its client." }
        }
        SharedTrigger::Deadlock | SharedTrigger::LoggedFailure | SharedTrigger::HeavyStatement => Asks::OwnReport,
        SharedTrigger::FailingStatement => {
            Asks::Nothing { reason: "PostgreSQL doesn't count the failed runs of a statement." }
        }
    },
    own: &[PostgresDiagnosticSignal::ASKS, PostgresDiagnosticIncident::ASKS],
    unasked: &[
        (
            "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.",
            &["postgres.timescale-jobs", "postgres.statement-definitions"],
        ),
        (
            "Maintenance opens no case by its duration alone, and the poll already shows whom it blocks.",
            &["postgres.maintenance-progress"],
        ),
        (
            "Only a scan compares the schema.",
            &[
                "postgres.columns",
                "postgres.foreign-keys",
                "postgres.check-constraints",
                "postgres.objects",
                "postgres.triggers",
                "postgres.partitions",
                "postgres.statistics",
            ],
        ),
    ],
    opened_by: &[
        (Opener::Read("postgres.activity"), &["LockWait", "LongRequest", "ClientWait", "TransactionMetadataWait"]),
        (Opener::Read("postgres.statement-counters"), &["HeavyStatement"]),
        (Opener::Read("postgres.replication"), &["SlotLost"]),
        (Opener::Read("postgres.cleanup"), &["PostgresCleanupHorizon"]),
        (Opener::Read("postgres.operational"), &["PostgresReplicationErrors", "ChecksumFailure"]),
        (Opener::Read("postgres.instance-operational"), &["ArchiveFailure"]),
        (Opener::Read("postgres.sequences"), &["SequenceBoundary"]),
        (Opener::Read("postgres.timescale-jobs"), &["TimescaleMaterializationLate", "TimescaleJobFailed"]),
        (Opener::LogFile, &["LoggedFailure"]),
        (
            Opener::Nothing { reason: "PostgreSQL writes a deadlock only into its log, where it is a logged failure." },
            &["Deadlock"],
        ),
        (Opener::Nothing { reason: "PostgreSQL doesn't count the failed runs of a statement." }, &["FailingStatement"]),
    ],
};
