//! Bind the original transaction and cache participants to their authenticated local source question.

use culprit_postgres_knowledge::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE;

use culprit_postgres_portable::capture::PostgresQuestion;

use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::transaction_metadata::{PostgresTransactionMetadata, TransactionRead};
pub fn bind_postgres_transaction(read: TransactionRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let point = read.point.map(|point| Box::new(point.map_actors(super::bind_locked_point)));
    let description = culprit_core::adapter_capture::read_description(
        focus,
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        read.context,
        PostgresTransactionMetadata::coverage(point.as_deref()),
    )?;
    let records = point
        .map(|point| {
            if !point.answers(&description) {
                return Err(CollectionStop::InvalidPage.error());
            }
            Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
                POSTGRES_TRANSACTION_METADATA_SOURCE,
                point.key()?,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::PostgresTransactionMetadata(point),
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
