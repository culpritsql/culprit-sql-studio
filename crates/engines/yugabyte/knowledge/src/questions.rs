//! What YugabyteDB is asked about a case, and which of its reads no case asks for.
use crate::diagnostic_incident::YugabyteDiagnosticIncident;
use culprit_protocol::{
    asks,
    recipes::{Asks, Questions, SharedTrigger},
};

asks!(YugabyteDiagnosticIncident {
    YsqlStorageWait => Asks::OwnReport,
    TserverMemoryLimit => Asks::OwnReport,
    TempFileLimit => Asks::OwnReport,
    YsqlTermination => Asks::OwnReport,
});

/// What a host registers for YugabyteDB.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => {
            Asks::Nothing { reason: "Culprit has no read for the holder of a distributed lock yet." }
        }
        SharedTrigger::LongRequest | SharedTrigger::ClientWait => {
            Asks::Nothing { reason: "Culprit has no read for the work of one running request yet." }
        }
        SharedTrigger::Deadlock | SharedTrigger::HeavyStatement => Asks::OwnReport,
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
};
