use crate::analysis::views::cleanup::native_reference;
use crate::{
    CleanupExplanation,
    telemetry::{MssqlCleanupHorizon, MssqlPersistentVersionStore},
};
use culprit_model::{format, t};

mod persistent_versions;
mod transactions;

pub(crate) fn accepts_native_point(fact: &crate::ObservationBody) -> bool {
    matches!(
        fact,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCleanupHorizon(
            _
        ))) | crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlPersistentVersionStore(_)
        ))
    )
}

pub(crate) fn is_empty_cleanup_horizon(fact: &crate::ObservationBody) -> bool {
    matches!(
        fact,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCleanupHorizon(horizon)))
            if horizon.oldest_confirmed.is_none() && horizon.oldest_unattributed_versioning.is_none()
    )
}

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
