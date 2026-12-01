//! PostgreSQL and TimescaleDB snapshot observation withdrawal and sharing redaction.

pub(crate) mod jobs;

use super::{FactShareDisposition, redact_resource_identity};
use crate::SourceId;
use crate::facts::PostgresFact;
use crate::telemetry::TIMESCALE_JOBS_SOURCE;

pub(crate) fn withdraw_for_sharing(fact: &mut PostgresFact) -> FactShareDisposition {
    if let PostgresFact::SettingsRead(read) = fact {
        read.withdraw_for_sharing();
    }
    FactShareDisposition::Keep
}

pub(crate) fn redact_for_sharing(fact: &mut PostgresFact, obs_source: &mut SourceId) -> FactShareDisposition {
    match fact {
        PostgresFact::TimescaleJobs { snapshot, read_complete } => {
            match jobs::redact_timescale_in_place(snapshot, *read_complete) {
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
            evidence.redact_for_sharing();
            if let Some(resource) = &mut evidence.resource {
                redact_resource_identity(resource);
            }
            FactShareDisposition::Keep
        }
        _ => FactShareDisposition::Keep,
    }
}
