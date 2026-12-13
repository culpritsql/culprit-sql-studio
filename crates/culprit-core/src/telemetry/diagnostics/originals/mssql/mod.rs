//! Interpret a SQL Server row only after the diagnostic original chose this source and admitted its target.
use super::{DiagnosticOriginalCondition, DiagnosticSourceKind};
use crate::facts::MssqlFact;
use culprit_model::EngineId;

impl DiagnosticSourceKind {
    pub(crate) fn mssql_resource_condition(
        self,
        fact: &MssqlFact,
        owner: &EngineId,
    ) -> Option<DiagnosticOriginalCondition> {
        if owner != &culprit_mssql::ID {
            return None;
        }
        match (self, fact) {
            (DiagnosticSourceKind::MemoryFailures, MssqlFact::MssqlOutOfMemory(_)) => {
                Some(DiagnosticOriginalCondition::MssqlOutOfMemory)
            }
            (DiagnosticSourceKind::Cleanup, MssqlFact::MssqlCleanupHorizon(row)) => {
                let boundary = row.oldest_confirmed.as_deref()?;
                Some(DiagnosticOriginalCondition::MssqlCleanupBoundary {
                    session: boundary.session.clone(),
                    transaction: boundary.transaction.clone(),
                })
            }
            _ => None,
        }
    }
}
