//! Shared copies keep every replication row and its receipt. Only passwords in names are cut.

use super::{SourceLabels, redact_read_context};
use crate::telemetry::*;
use culprit_model::StampLookup;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::redact::public;
use culprit_protocol::ObservationReadContext;

pub(super) fn redact(
    mut read: Box<ReplicationSnapshot>,
    lookup: &StampLookup<'_>,
    sources: &mut SourceLabels<'_, '_>,
) -> Result<Box<ReplicationSnapshot>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for source in &mut read.sources {
        source.source = sources.name(&source.source);
    }
    match &mut read.context {
        ReplicationReadContext::Observation { context: ObservationReadContext::Native { context } } => {
            redact_read_context(context, lookup);
        }
        ReplicationReadContext::Observation {
            context: ObservationReadContext::Collector { observed_from, observed_until },
        } => public((observed_from, observed_until)),
        ReplicationReadContext::Hyperscale { context, scope } => {
            redact_read_context(context, lookup);
            public(scope);
        }
    }
    for row in &mut read.observations {
        row.source = sources.name(&row.source);
        match &mut row.fact {
            ReplicationFact::Engine(fact) => fact.redact_replication_for_sharing(lookup)?,
            ReplicationFact::Native(sample) => sources.project_replication(sample)?,
        }
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}
