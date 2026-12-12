//! PostgreSQL and TimescaleDB snapshot observation withdrawal and sharing redaction.

pub(crate) mod jobs;
#[cfg(test)]
mod retention;

use crate::SourceId;
use crate::facts::PostgresFact;
use crate::telemetry::TIMESCALE_JOBS_SOURCE;
use culprit_protocol::redact::FactShareDisposition;

pub(crate) fn withdraw_for_sharing(fact: &mut PostgresFact) -> FactShareDisposition {
    match fact {
        PostgresFact::SettingsRead(read) => {
            read.withdraw_for_sharing();
            FactShareDisposition::Keep
        }
        // Snapshot sharing cannot replace a captured row's original receipt or actor identity.
        // The independently validated scan population is projected by RetentionSnapshot::redact_for_sharing.
        PostgresFact::Retention(_) | PostgresFact::RetentionCoverage(_) => {
            FactShareDisposition::DropAndRecordUnavailable {
                order: 6,
                source: crate::telemetry::POSTGRES_CLEANUP_SOURCE,
                message: crate::message!("core.redact.collection_omitted"),
            }
        }
        PostgresFact::PostgresTransactionMetadata(_) => FactShareDisposition::DropAndRecordUnavailable {
            order: 7,
            source: crate::telemetry::POSTGRES_TRANSACTION_METADATA_SOURCE,
            message: crate::message!("core.redact.collection_omitted"),
        },
        _ => FactShareDisposition::Keep,
    }
}

pub(crate) fn redact_for_sharing(
    fact: &mut PostgresFact,
    obs_source: &mut SourceId,
    lookup: &culprit_model::StampLookup<'_>,
) -> FactShareDisposition {
    match fact {
        PostgresFact::TimescaleJobs { snapshot, read_complete } => {
            match jobs::redact_timescale_in_place(snapshot, *read_complete, lookup) {
                Ok(()) => {
                    *obs_source = TIMESCALE_JOBS_SOURCE.into();
                    FactShareDisposition::Keep
                }
                Err(_) => FactShareDisposition::DropAndRecordUnavailable {
                    order: 3,
                    source: TIMESCALE_JOBS_SOURCE,
                    message: crate::message!("view.jobs.invalid"),
                },
            }
        }
        PostgresFact::LogFailures(evidence) => {
            culprit_postgres_knowledge::redact::redact_log_failures(evidence, lookup);
            FactShareDisposition::Keep
        }
        _ => FactShareDisposition::Keep,
    }
}
