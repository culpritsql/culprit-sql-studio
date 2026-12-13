//! Bind the original transaction and cache participants to their authenticated local source question.

use crate::telemetry::NativeDataset;
use culprit_postgres_knowledge::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE;

use culprit_postgres_portable::capture::{PostgresDataset, PostgresQuestion};

use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_postgres_knowledge::transaction_metadata::TransactionRead;
use culprit_protocol::SourcePartition;
pub fn bind_postgres_transaction(read: TransactionRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let context = read.context;
    let point = read.point.map(|point| {
        Box::new(PostgresTransactionMetadata {
            observed_at: point.observed_at,
            database_oid: point.database_oid,
            database: point.database,
            focus: point.focus,
            request_end: point.request_end,
            caches: point.caches.into_iter().map(crate::facts::postgres::bind_backend_cache).collect(),
            cache_rows: point.cache_rows,
            cache_limited: point.cache_limited,
            slrus: point.slrus,
            retention: point.retention,
            retainer_rows: point.retainer_rows,
            retainer_limited: point.retainer_limited,
        })
    });
    let count = u32::from(point.is_some());
    let complete = point.as_ref().is_none_or(|point| point.observation_is_complete());
    let mut coverage = StateSourceCoverage::observed(POSTGRES_TRANSACTION_METADATA_SOURCE.into(), count, complete);
    if point.as_ref().is_some_and(|point| point.cache_limited || point.retainer_limited) {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    let description = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: count,
                sources: vec![coverage],
            },
            SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            focus.key()?,
            Box::new(context),
        ),
    };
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
