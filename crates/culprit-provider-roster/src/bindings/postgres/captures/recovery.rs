//! Attach the authenticated request to original local recovery endpoints.

use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_postgres_knowledge::secondary_recovery::RecoveryRead;

pub fn bind_postgres_recovery(read: RecoveryRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let original = focus.readable_secondary_request().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    let point = PostgresFact::ReadableSecondaryRecovery(Box::new(read.bind_original(original)?));
    let (description, record) = recovery_source_read(point, focus, |coverage| coverage)?;
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::InvalidPage.error().with_diagnostic_from(&mismatch));
    }
    Ok(FrozenObservation { description, records: vec![record] })
}
