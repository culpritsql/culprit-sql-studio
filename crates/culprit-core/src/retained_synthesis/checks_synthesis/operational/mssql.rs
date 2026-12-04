use crate::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
};

impl ObservationBody {
    pub(super) fn supports_retained_finding(&self, check: &str) -> bool {
        let ObservationBody::Engine(EngineFact::Mssql(fact)) = self else { return false };
        matches!(
            (fact, check),
            (MssqlFact::MssqlCleanupHorizon(_), "held-cleanup")
                | (MssqlFact::DatabaseProperties(_), "integrity-check-overdue")
                | (MssqlFact::MssqlBackupHistory(_), "backup-retention-short")
        )
    }
}
