//! Shared copies keep every replication row and its receipt. Only passwords in names are cut.

use super::redact_read_context;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::hide_secrets;
use culprit_model::redact::{public, redact_native_replication_sample};
use culprit_protocol::ObservationReadContext;

pub(super) fn redact(
    mut read: Box<ReplicationSnapshot>,
    known_property: impl Fn(&str) -> bool,
) -> Result<Box<ReplicationSnapshot>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for source in &mut read.sources {
        hide_secrets([&mut source.source]);
    }
    match &mut read.context {
        ReplicationReadContext::Observation { context: ObservationReadContext::Native { context } } => {
            redact_read_context(context);
        }
        ReplicationReadContext::Observation {
            context: ObservationReadContext::Collector { observed_from, observed_until },
        } => public((observed_from, observed_until)),
        ReplicationReadContext::Member { context, member } => {
            redact_read_context(context);
            member.redact_replication_for_sharing()?;
        }
    }
    for row in &mut read.observations {
        hide_secrets([&mut row.source]);
        match &mut row.fact {
            ReplicationFact::Engine(fact) => fact.redact_replication_for_sharing()?,
            ReplicationFact::Native(sample) => redact_native_replication_sample(sample, &known_property)?,
        }
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}
