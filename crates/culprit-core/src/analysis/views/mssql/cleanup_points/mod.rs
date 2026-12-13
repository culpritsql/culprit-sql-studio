use crate::analysis::views::cleanup::native_reference;
use culprit_model::cleanup_report::CleanupExplanation;
use culprit_mssql::operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon};

mod persistent_versions;
mod transactions;

impl crate::Observation {
    pub(crate) fn cleanup_point_explanation(&self) -> Option<CleanupExplanation> {
        match &self.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlPersistentVersionStore(store),
            )) => Some(persistent_versions::explain(self, store)),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCleanupHorizon(horizon),
            )) => Some(transactions::explain(self, horizon)),
            _ => None,
        }
    }
}
