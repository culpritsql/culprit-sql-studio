//! Sharing retains native measurements without publishing replication endpoints or current lookup identities.

use super::{SourceLabels, redact_read_context};
use crate::telemetry::*;
use culprit_model::StampLookup;
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_protocol::ObservationReadContext;

pub(super) fn redact(
    mut read: Box<ReplicationSnapshot>,
    lookup: &StampLookup<'_>,
    sources: &mut SourceLabels<'_, '_>,
) -> Result<Box<ReplicationSnapshot>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    // The private original selected DB/member proof is indivisible; sharing cannot recreate it from labels.
    let mut observation = read.context.into_observation();
    read.observations.retain(|row| match &row.fact {
        ReplicationFact::Engine(fact) => !fact.is_withheld_replication_fact(),
        ReplicationFact::Native(_) => true,
    });
    for source in &mut read.sources {
        if culprit_mssql::replication::samples::is_topology_source(&source.source) {
            *source = StateSourceCoverage::unavailable(
                source.source.clone(),
                culprit_model::error::ErrorCode::Unsupported,
                None,
            );
        }
        source.source = sources.name(&source.source);
    }
    if let ObservationReadContext::Native { context } = &mut observation {
        redact_read_context(context, lookup);
    }
    read.context = observation.into();
    let owner = crate::engines::native_spec_for_id(sources.owner());
    for row in &mut read.observations {
        row.source = sources.name(&row.source);
        match &mut row.fact {
            ReplicationFact::Engine(fact) => fact.redact_replication_for_sharing(lookup)?,
            ReplicationFact::Native(sample) => {
                culprit_model::redact::redact_native_replication_with_labels(
                    sample,
                    lookup,
                    |kind, value| sources.project(kind, value),
                    |key, name| owner.declares_replication_counter(key, name),
                )?;
            }
        }
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}
