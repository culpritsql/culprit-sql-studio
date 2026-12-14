//! Original native transaction metadata keeps cache state, shared counters and retention sources independent.
use crate::telemetry::{ActivityObservation, CollectionDescription, SourceReadQuestion};
use culprit_postgres_portable::capture::PostgresQuestion;

pub type PostgresSubtransactionCache =
    culprit_postgres_knowledge::transaction_metadata::PostgresSubtransactionCache<ActivityObservation>;
pub type PostgresTransactionMetadata =
    culprit_postgres_knowledge::transaction_metadata::PostgresTransactionMetadata<ActivityObservation>;

pub fn transaction_metadata_fits_source(point: &PostgresTransactionMetadata, source: &CollectionDescription) -> bool {
    crate::telemetry::SourceObservation::bound_read_snapshot(
        source,
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
    )
    .is_some_and(|(snapshot, header)| {
        header.execution.target == source.target
            && snapshot.coverage_state().is_ok_and(|state| point.matches_result(&header.execution, state))
    })
}

impl crate::Observation {
    pub(crate) fn transaction_metadata_point(
        &self,
        source: &CollectionDescription,
    ) -> Option<&PostgresTransactionMetadata> {
        let crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::PostgresTransactionMetadata(point)) =
            self.body.engine_fact()?
        else {
            return None;
        };
        transaction_metadata_fits_source(point, source).then_some(point.as_ref())
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[cfg(test)]
#[path = "transaction_metadata/xmin_tests.rs"]
mod xmin_tests;
