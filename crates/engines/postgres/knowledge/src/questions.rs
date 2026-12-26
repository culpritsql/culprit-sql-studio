//! What PostgreSQL is asked about a case, and which of its reads no case asks for.
use crate::{diagnostic_incident::PostgresDiagnosticIncident, diagnostic_signal::PostgresDiagnosticSignal};
use culprit_protocol::{
    asks,
    recipes::{Asks, Questions, SharedTrigger},
};

asks!(PostgresDiagnosticSignal {
    TransactionMetadataWait => Asks::Reads(&["postgres.transaction-metadata"]),
});

asks!(PostgresDiagnosticIncident {
    SlotLost => Asks::OwnReport,
    PostgresCleanupHorizon => Asks::OwnReport,
    PostgresReplicationErrors => Asks::OwnReport,
    SequenceBoundary => Asks::OwnReport,
    ChecksumFailure => Asks::OwnReport,
    ArchiveFailure => Asks::OwnReport,
    TimescaleMaterializationLate => Asks::OwnReport,
    TimescaleJobFailed => Asks::OwnReport,
});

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
        SharedTrigger::Deadlock | SharedTrigger::HeavyStatement => Asks::OwnReport,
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
};
