//! Original native transaction metadata keeps cache state, shared counters and retention sources independent.
use super::RetentionObservation;
use crate::telemetry::PostgresQuestion;
use crate::telemetry::{
    ActivityObservation, ActivityWaitClass, CollectionDescription, PostgresDataset, SessionNativeContext,
    SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadQuestion,
};
use culprit_model::{ActivityScopeBasis, NativeActivityIdentity, ObservationBounds};
use culprit_postgres_knowledge::transaction_metadata::{ActorWitness, TransactionActor};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_postgres_knowledge::retention::MAX_TRANSACTION_METADATA_RETAINERS;
pub use culprit_postgres_knowledge::transaction_metadata::{
    MAX_TRANSACTION_METADATA_BACKENDS, POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruCounters, PostgresSlruKind,
};

/// Native wait-family semantics supplied by the provider, never inferred from arbitrary lock counts or SQL.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum TransactionMetadataWait {
    Subtransaction,
    MultiXact,
}
impl TransactionMetadataWait {
    pub fn from_class(class: ActivityWaitClass) -> Option<Self> {
        match class {
            ActivityWaitClass::SubtransactionMetadata => Some(Self::Subtransaction),
            ActivityWaitClass::MultiTransactionMetadata => Some(Self::MultiXact),
            _ => None,
        }
    }
    pub const fn class(self) -> ActivityWaitClass {
        match self {
            Self::Subtransaction => ActivityWaitClass::SubtransactionMetadata,
            Self::MultiXact => ActivityWaitClass::MultiTransactionMetadata,
        }
    }
}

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
            && self.has_session_generation_authority()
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
}

/// One cluster-shared counter family, with the exact independent endpoint receipts and native clocks.
/// It does not identify the request or transaction responsible for these operations.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
pub enum PostgresSlruChange {
    Observed {
        kind: PostgresSlruKind,
        native_name: String,
        scope: crate::MeasurementScope,
        before: Box<DiagnosticEvidenceRef>,
        after: Box<DiagnosticEvidenceRef>,
        before_context: Box<NativeReadContext>,
        after_context: Box<NativeReadContext>,
        observed_from: String,
        observed_until: String,
        stats_reset: String,
        before_state: crate::SourceState,
        after_state: crate::SourceState,
        counters: Vec<PostgresSlruCounterChange>,
    },
    Unavailable {
        kind: PostgresSlruKind,
        reason: PostgresSlruChangeGap,
    },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct PostgresSlruCounterChange {
    /// Documented native pg_stat_slru field, never a query or SAVEPOINT count.
    pub native_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<String>,
    /// None retains missing/decreased fields separately from observed zero changes.
    #[serde(deserialize_with = "Option::deserialize")]
    pub change: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresSlruChangeGap {
    MissingPoint,
    AmbiguousPoint,
    UnreadBody,
    IncompatibleOwner,
    RoleChanged,
    UnorderedClocks,
    UnknownReset,
    ResetChanged,
    ResetClock,
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[cfg(test)]
#[path = "transaction_metadata/xmin_tests.rs"]
mod xmin_tests;
