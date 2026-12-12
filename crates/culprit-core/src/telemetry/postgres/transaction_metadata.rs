//! Original native transaction metadata keeps cache state, shared counters and retention sources independent.
use super::RetentionObservation;
use crate::telemetry::PostgresQuestion;
use crate::telemetry::{
    ActivityObservation, CollectionDescription, PostgresDataset, SessionNativeContext, SnapshotCaptureHeader,
    SnapshotDataset, SourceObservation, SourceReadQuestion,
};
use culprit_model::{ActivityScopeBasis, NativeActivityIdentity, ObservationBounds};
use culprit_postgres_knowledge::transaction_metadata::{ActorWitness, TransactionActor};
use culprit_protocol::SourcePartition;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_postgres_knowledge::retention::MAX_TRANSACTION_METADATA_RETAINERS;
pub use culprit_postgres_knowledge::transaction_metadata::{
    MAX_TRANSACTION_METADATA_BACKENDS, POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruChange, PostgresSlruChangeGap,
    PostgresSlruCounterChange, PostgresSlruCounters, PostgresSlruKind, TransactionMetadataWait,
};

pub type PostgresSubtransactionCache =
    culprit_postgres_knowledge::transaction_metadata::PostgresSubtransactionCache<ActivityObservation>;
pub type PostgresTransactionMetadata =
    culprit_postgres_knowledge::transaction_metadata::PostgresTransactionMetadata<ActivityObservation>;

impl TransactionActor for ActivityObservation {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>> {
        let native = match self.session_context.as_deref()?.native.as_deref()? {
            SessionNativeContext::Postgres(native) => native,
            _ => return None,
        };
        (self.is_valid()
            && self.has_session_generation_authority_for_profile(crate::engines::native_policy::postgres())
            && matches!(self.scope, ActivityScopeBasis::SessionDatabase | ActivityScopeBasis::RequestDatabase))
        .then_some(ActorWitness {
            key: &self.key,
            database_oid: native.database_oid.as_deref(),
            backend_type: native.backend_type.as_deref(),
            idle: self.idle,
            statement_available: self.statement.is_available(),
        })
    }

    fn transaction_database_matches(&self, database: &str) -> bool {
        self.database_context_is_consistent(database)
    }
}

pub fn transaction_metadata_fits_source(point: &PostgresTransactionMetadata, source: &CollectionDescription) -> bool {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(header)),
        scope: Some(_),
    } = &source.observation
    else {
        return false;
    };
    let execution = &header.execution;
    let Some(database) = source.target.database() else { return false };
    point.is_valid()
        && source.observation.source_read_question()
            == Some(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
        && source.target.engine() == crate::engine_ids::POSTGRES
        && snapshot.dataset == SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata)
        && snapshot
            .coverage_state()
            .is_ok_and(|state| state != crate::SourceState::Collected || point.observation_is_complete())
        && database.database == point.database
        && execution.target == source.target
        && source.partition == SourcePartition::Target
        && execution.has_qualified_local_owner()
        && execution.database_writable.is_some()
        && ObservationBounds::new(&execution.observed_from, &execution.observed_until).is_some_and(|bounds| {
            bounds.contains(&point.observed_at)
                && point.slrus.iter().all(|row| bounds.contains(&row.observed_at))
                && point.retention.holders.iter().all(|holder| bounds.contains(&holder.observed_at))
        })
}

pub(crate) fn redact_transaction_metadata(
    point: &mut PostgresTransactionMetadata,
    grammar: &crate::dialect::GrammarProfile,
) {
    for row in &mut point.caches {
        row.actor.redact_for_grammar(grammar);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct TransactionMetadataReport {
    pub mechanism: TransactionMetadataWait,
    pub source_state: crate::SourceState,
    pub summary: String,
    pub investigation: String,
    pub verify: String,
    pub observed_overflows: Vec<NativeActivityIdentity>,
    pub slru_changes: Vec<PostgresSlruChange>,
    pub observed_xmin_sources: Vec<RetentionObservation>,
    pub limitations: Vec<String>,
    /// Catalog messages whose render is `limitations`. Absent on older rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitation_messages: Vec<crate::i18n::Message>,
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[cfg(test)]
#[path = "transaction_metadata/xmin_tests.rs"]
mod xmin_tests;
