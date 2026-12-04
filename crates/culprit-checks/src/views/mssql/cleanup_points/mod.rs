use crate::views::cleanup::native_reference;
use culprit_core::{
    CleanupExplanation,
    telemetry::{MssqlCleanupHorizon, MssqlPersistentVersionStore},
};
use culprit_model::{format, t};

mod persistent_versions;
mod transactions;

pub(crate) fn accepts_native_point(fact: &culprit_core::ObservationBody) -> bool {
    matches!(
        fact,
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCleanupHorizon(_)
        )) | culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlPersistentVersionStore(_)
        ))
    )
}

pub(crate) fn is_empty_cleanup_horizon(fact: &culprit_core::ObservationBody) -> bool {
    matches!(
        fact,
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlCleanupHorizon(horizon)))
            if horizon.oldest_confirmed.is_none() && horizon.oldest_unattributed_versioning.is_none()
    )
}

pub(crate) fn explain_point(row: &culprit_core::Observation) -> Option<CleanupExplanation> {
    match &row.body {
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlPersistentVersionStore(store),
        )) => Some(persistent_versions::explain(row, store)),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCleanupHorizon(horizon),
        )) => Some(transactions::explain(row, horizon)),
        _ => None,
    }
}
