//! What PostgreSQL is asked about a case, and which of its reads no case asks for.
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident, diagnostic_signal::PostgresDiagnosticSignal,
    reads::recipes::REGISTRATIONS,
};
use culprit_model::Result;
use culprit_protocol::recipes::{Asks, First, Opener, Questions, SharedTrigger};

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
            &["postgres.statement-definitions"],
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
        (
            Opener::Read("postgres.activity", First::Sorted("CASE WHEN wait_event_type='Lock' THEN 0")),
            &["LockWait", "LongRequest", "ClientWait", "TransactionMetadataWait"],
        ),
        (Opener::Read("postgres.statement-counters", First::Picked("WHERE s.dbid=")), &["HeavyStatement"]),
        (
            Opener::Read(
                "postgres.replication",
                First::Sorted("native_source<>'pg_recovery',coalesce(native_values::jsonb->>'wal_status','')<>'lost'"),
            ),
            &["SlotLost"],
        ),
        (
            Opener::Read(
                "postgres.cleanup",
                First::Sorted(
                    "native_source<>'cleanup-horizon-coverage',least(row_number() OVER (ORDER BY of_data DESC NULLS LAST),",
                ),
            ),
            &["PostgresCleanupHorizon"],
        ),
        (
            Opener::Read(
                "postgres.operational",
                First::Sorted("CASE WHEN native_source='pg_stat_subscription_stats' THEN"),
            ),
            &["PostgresReplicationErrors", "ChecksumFailure"],
        ),
        (
            Opener::Read("postgres.instance-operational", First::All("The server has one archiver.")),
            &["ArchiveFailure"],
        ),
        (
            Opener::Read(
                "postgres.sequences",
                First::Sorted("listed.used / nullif(listed.max_value::numeric - listed.min_value::numeric, 0) DESC"),
            ),
            &["SequenceBoundary"],
        ),
        (
            Opener::Read(
                "postgres.timescale-jobs",
                First::Sorted("pg_catalog.jsonb_build_array(c.view_schema,c.view_name)=ANY($1::text[]::jsonb[]) DESC"),
            ),
            &["TimescaleMaterializationLate"],
        ),
        // The jobs say which one failed last. The runs also have the failures before a later success.
        (
            Opener::Read(
                "postgres.timescale-jobs",
                First::Sorted("CASE WHEN s.last_run_status='Failed' THEN s.last_run_started_at END DESC NULLS LAST"),
            ),
            &["TimescaleJobFailed"],
        ),
        (
            Opener::Read(
                "postgres.timescale-jobs",
                First::Sorted("((r.succeeded IS FALSE) AND r.start_time=f.last_failure) DESC"),
            ),
            &["TimescaleJobFailed"],
        ),
        (Opener::LogFile, &["LoggedFailure"]),
        (
            Opener::Nothing { reason: "PostgreSQL writes a deadlock only into its log, where it is a logged failure." },
            &["Deadlock"],
        ),
        (Opener::Nothing { reason: "PostgreSQL doesn't count the failed runs of a statement." }, &["FailingStatement"]),
    ],
    statements: |recipe| {
        let read = REGISTRATIONS.iter().filter(|read| read.id == recipe);
        let sent = read.flat_map(|read| (14..=18).map(|major| read.statements(major * 10_000)));
        Ok(sent.collect::<Result<Vec<_>>>()?.concat())
    },
};
