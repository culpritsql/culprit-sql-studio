//! Original native transaction metadata keeps cache state, shared counters and retention sources independent.
use crate::telemetry::{ActivityObservation, CollectionDescription};

pub type PostgresSubtransactionCache =
    culprit_postgres_knowledge::transaction_metadata::PostgresSubtransactionCache<ActivityObservation>;
pub type PostgresTransactionMetadata =
    culprit_postgres_knowledge::transaction_metadata::PostgresTransactionMetadata<ActivityObservation>;

impl crate::Observation {
    pub(crate) fn transaction_metadata_point(
        &self,
        source: &CollectionDescription,
    ) -> Option<&PostgresTransactionMetadata> {
        let crate::facts::EngineFact::Postgres(fact) = self.body.engine_fact()? else { return None };
        fact.answering_point(source)
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[cfg(test)]
#[path = "transaction_metadata/xmin_tests.rs"]
mod xmin_tests;
