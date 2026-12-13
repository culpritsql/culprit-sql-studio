//! Attach the authenticated request to original local recovery endpoints.

use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::secondary_recovery::RecoveryRead;

pub fn bind_postgres_recovery(read: RecoveryRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let original = focus.readable_secondary_request().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    let origin = read.focus.as_origin();
    if origin.target != &original.target
        || origin.partition != &original.partition
        || origin.database_writable != original.database_writable
        || origin.actor != &original.original.key
        || origin.statement_identity != &original.statement_identity
        || origin.observed_at != original.original_observed_at
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = PostgresReadableSecondaryRecoveryPoint {
        context: read.context,
        focus: Box::new(original.clone()),
        observed_at: read.observed_at,
        checked_until: read.checked_until,
        binding: read.binding,
        membership: read.membership,
        request_end: read.request_end,
        before: read.before,
        after: read.after,
    };
    let (description, record) = postgres_recovery_source_read(point, focus)?;
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::InvalidPage.error().with_diagnostic_from(&mismatch));
    }
    Ok(FrozenObservation { description, records: vec![record] })
}
