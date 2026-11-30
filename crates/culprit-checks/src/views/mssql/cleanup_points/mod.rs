use crate::views::cleanup::native_reference;
use culprit_core::{
    CleanupExplanation, format, t,
    telemetry::{
        MssqlCleanupHorizon, MssqlOperationalFact, MssqlPersistentVersionStore, OperationalFact, OperationalObservation,
    },
};

mod persistent_versions;
mod transactions;

pub(crate) fn accepts_native_point(fact: &OperationalFact) -> bool {
    matches!(
        fact,
        OperationalFact::Mssql(
            MssqlOperationalFact::MssqlCleanupHorizon(_) | MssqlOperationalFact::MssqlPersistentVersionStore(_)
        )
    )
}

pub(crate) fn is_empty_cleanup_horizon(fact: &OperationalFact) -> bool {
    matches!(
        fact,
        OperationalFact::Mssql(MssqlOperationalFact::MssqlCleanupHorizon(horizon))
            if horizon.oldest_confirmed.is_none() && horizon.oldest_unattributed_versioning.is_none()
    )
}

pub(crate) fn explain_point(row: &OperationalObservation) -> Option<CleanupExplanation> {
    match &row.fact {
        OperationalFact::Mssql(MssqlOperationalFact::MssqlPersistentVersionStore(store)) => {
            Some(persistent_versions::explain(row, store))
        }
        OperationalFact::Mssql(MssqlOperationalFact::MssqlCleanupHorizon(horizon)) => {
            Some(transactions::explain(row, horizon))
        }
        _ => None,
    }
}
