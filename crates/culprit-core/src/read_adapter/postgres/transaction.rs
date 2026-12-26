//! Bind the original transaction and cache participants to their authenticated local source question.

use culprit_postgres_knowledge::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE;

use culprit_postgres_portable::capture::PostgresQuestion;

use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::transaction_metadata::TransactionRead;
pub fn bind_postgres_transaction(read: TransactionRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let point = read.point.map(|point| Box::new(point.map_actors(family_activity::bind_locked_point)));
    let description = crate::adapter_capture::read_description(
        focus,
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        read.context,
        PostgresTransactionMetadata::coverage(point.as_deref()),
    )?;
    let records = point
        .map(|point| {
            if !transaction_metadata_fits_source(&point, &description) {
                return Err(CollectionStop::InvalidPage.error());
            }
            Ok(TelemetryRecord::Operational(crate::Observation::sample(
                POSTGRES_TRANSACTION_METADATA_SOURCE,
                point.key()?,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::PostgresTransactionMetadata(point),
                )),
            )))
        })
        .transpose()?
        .into_iter()
        .collect();
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::InvalidPage.error().with_diagnostic_from(&mismatch));
    }
    Ok(FrozenObservation { description, records })
}
