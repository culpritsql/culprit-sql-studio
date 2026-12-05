use crate::analysis::views::cleanup::native_reference;
use crate::{
    CleanupExplanation,
    telemetry::{MssqlCleanupHorizon, MssqlPersistentVersionStore},
};

mod persistent_versions;
mod transactions;

pub(crate) fn explain_point(row: &crate::Observation) -> Option<CleanupExplanation> {
    match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlPersistentVersionStore(store),
        )) => Some(persistent_versions::explain(row, store)),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlCleanupHorizon(horizon),
        )) => Some(transactions::explain(row, horizon)),
        _ => None,
    }
}
