//! What PostgreSQL is asked about a case, and which of its reads no case asks for.
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    diagnostic_signal::PostgresDiagnosticSignal,
    reads::recipes::{REGISTRATIONS, RELEASES, Registration, version_of},
};
use culprit_protocol::recipes::{Asks, CaseReads, First, Opener, Questions, SentByRead, SharedTrigger};

pub(crate) const OPERATIONAL: &[Opener] =
    &[Opener::Read("postgres.operational", First::Sorted("CASE WHEN native_source='pg_stat_subscription_stats' THEN"))];
pub(crate) const POLL: &[Opener] =
    &[Opener::Read("postgres.activity", First::Sorted("CASE WHEN wait_event_type='Lock' THEN 0"))];

/// What a host registers for PostgreSQL.
pub const QUESTIONS: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => CaseReads { opened_by: POLL, asks: Asks::Reads(&["postgres.blocking"]) },
        SharedTrigger::LongRequest => CaseReads {
            opened_by: POLL,
            // The first brings the statement. The second finds only a COPY, and says how far it is.
            asks: Asks::Reads(&[
                "postgres.blocking",
                "postgres.current-request-work",
                "postgres.readable-secondary-recovery",
            ]),
        },
        // PostgreSQL measures neither how long the wait lasts nor how much the request has sent. So a case of it opens only
        // for a request that takes too long. The first read brings its statement, and the second says how far a COPY is.
        SharedTrigger::ClientWait => {
            CaseReads { opened_by: POLL, asks: Asks::Reads(&["postgres.blocking", "postgres.current-request-work"]) }
        }
        SharedTrigger::Deadlock => CaseReads {
            opened_by: &[Opener::Nothing {
                reason: "PostgreSQL writes a deadlock only into its log, where it is a logged failure.",
            }],
            asks: Asks::OwnReport,
        },
        SharedTrigger::LoggedFailure => CaseReads { opened_by: &[Opener::LogFile], asks: Asks::OwnReport },
        SharedTrigger::HeavyStatement => CaseReads {
            opened_by: &[Opener::Read("postgres.statement-counters", First::Picked("WHERE s.dbid="))],
            asks: Asks::OwnReport,
        },
        SharedTrigger::FailingStatement => CaseReads {
            opened_by: &[Opener::Nothing { reason: "PostgreSQL doesn't count the failed runs of a statement." }],
            asks: Asks::Nothing { reason: "PostgreSQL doesn't count the failed runs of a statement." },
        },
    },
    own: &[PostgresDiagnosticSignal::CASES, PostgresDiagnosticIncident::CASES],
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
    sent: || {
        let sent = |read: &Registration| {
            // Two reads need more than PostgreSQL 14 has. They say so instead of sending anything to it.
            let releases = RELEASES.iter().filter_map(|release| read.statements(version_of(release)).ok());
            SentByRead { id: read.id, statements: releases.flatten().collect() }
        };
        Ok(REGISTRATIONS.iter().map(sent).collect())
    },
};
