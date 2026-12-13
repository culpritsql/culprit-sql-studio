use crate::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::resources::OpenTransaction;

impl ObservationBody {
    pub(super) fn supports_retained_finding(&self, check: &str) -> bool {
        let ObservationBody::Engine(EngineFact::Mssql(fact)) = self else { return false };
        matches!(
            (fact, check),
            (MssqlFact::DatabaseProperties(_), "integrity-check-overdue")
                | (MssqlFact::MssqlBackupHistory(_), "backup-retention-short")
        )
    }
}

impl crate::Observation {
    // A positive displayed version-store measurement cites its own database sample.
    // The projected transaction supplies the native owner and decides whether that gauge applies.
    pub(super) fn supports_retained_cleanup(&self, transaction: &OpenTransaction) -> bool {
        if let Some(crate::facts::CleanupObservation::Horizon(horizon)) = self.body.cleanup_observation() {
            return horizon.oldest_confirmed.as_ref().is_some_and(|owner| owner.session.id == transaction.session);
        }
        transaction.held_bytes.is_some_and(|bytes| bytes > 0.0) && self.retained_version_store_bytes().is_some()
    }
}
