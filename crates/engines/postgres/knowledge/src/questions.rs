//! What PostgreSQL is asked about a case, and which of its reads no case asks for.
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    diagnostic_signal::PostgresDiagnosticSignal,
    reads::recipes::{REGISTRATIONS, Registration},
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
        // PostgreSQL names the wait. It measures neither how long it lasts nor how much the request has sent, so only a
        // second poll shows that the client has stopped.
        SharedTrigger::ClientWait => CaseReads {
            opened_by: &[Opener::NotYet {
                gap: "Its poll shows ClientWrite, and no rule says when a client has stopped.",
            }],
            asks: Asks::Nothing { reason: "No case of it is opened yet." },
        },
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
            let releases = (14..=18).filter_map(|major| read.statements(major * 10_000).ok());
            SentByRead { id: read.id, statements: releases.flatten().collect() }
        };
        Ok(REGISTRATIONS.iter().map(sent).collect())
    },
};
