use culprit_core::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
};
pub(super) fn supports_finding(body: &ObservationBody, check: &str) -> bool {
    let ObservationBody::Engine(EngineFact::Mssql(fact)) = body else { return false };
    matches!(
        (fact, check),
        (MssqlFact::MssqlCleanupHorizon(_), "held-cleanup")
            | (MssqlFact::DatabaseProperties(_), "integrity-check-overdue")
            | (MssqlFact::MssqlBackupHistory(_), "backup-retention-short")
    )
}
