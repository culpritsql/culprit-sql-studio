//! SQL Server native facts (`MssqlFact`).

use culprit_protocol::own_rows::Lends;

use culprit_mssql::{
    native_failures::extended_events::MssqlExtendedEventsSnapshot, operations::transactions::MssqlCleanupHorizon,
    resources::space::OperationalSpace, suspect_pages::SuspectPageSample,
};

/// What Workspace still asks SQL Server through Core, until its own files of SQL Server move too.
pub use culprit_mssql::{catalog, facts::scan, operations, own_reports, query_store, resources};

mod investigations;
mod kept;
#[cfg(test)]
mod reader_work;
mod replication;
pub use investigations::focused_request_memory;
mod telemetry;

impl EngineFact {
    pub(crate) fn tuning_evidence(&self) -> Option<culprit_mssql::workload_advice::capture::TuningEvidence<'_>> {
        let Self::Mssql(fact) = self else { return None };
        fact.tuning_evidence()
    }
}

/// Attach an owner-finished SQL Server plan to the native plan union.
pub fn bind_plan(
    plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let (portable, native) = plan.into_parts();
    culprit_portable_roster::BuiltinPlan::from_parts(
        portable,
        native.map(|facts| culprit_portable_roster::AnyNativePlan::Mssql(Box::new(facts))),
    )
}

use super::EngineFact;
use crate::{observation::DeclaredSample, telemetry::*};
/// Host instantiation of the SQL Server catalogue. The owner defines the wire cases.
pub type MssqlFact = culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, crate::Observation>;

impl From<SuspectPageSample> for crate::Observation {
    fn from(sample: SuspectPageSample) -> Self {
        Self::declared_sample(DeclaredSample::SuspectPages(Box::new(sample)))
    }
}

/// The two kinds of rows that are saved beside the facts.
macro_rules! lends_saved {
    ($($own:ty, $saved:pat => $sample:ident;)+) => {$(
        impl Lends<$own> for crate::Observation {
            fn lend(&self) -> Option<&$own> {
                let $saved = &self.body else { return None };
                Some($sample)
            }
        }
    )+};
}
lends_saved! {
    OperationalSpace, crate::ObservationBody::OperationalSpace(sample) => sample;
    SuspectPageSample, crate::ObservationBody::DeclaredSample(DeclaredSample::SuspectPages(sample)) => sample;
}

pub(crate) trait MssqlHostFact {
    fn project_unowned_failures(&mut self, disclosure: culprit_model::AdviceDisclosure) -> bool;
}

impl MssqlHostFact for MssqlFact {
    fn project_unowned_failures(&mut self, disclosure: culprit_model::AdviceDisclosure) -> bool {
        let Self::ExtendedEvents(input) = self else {
            return false;
        };
        if input.resource.is_some() {
            return false;
        }
        if !disclosure.allows_original() {
            input.redact_for_sharing();
        }
        true
    }
}

impl From<culprit_mssql::focused_recipe::MssqlFocusedRecipeKind> for FocusedRecipeKind {
    fn from(kind: culprit_mssql::focused_recipe::MssqlFocusedRecipeKind) -> Self {
        Self::Mssql(kind)
    }
}

impl crate::Observation {
    pub(crate) fn cleanup_boundary(&self) -> Option<(&str, &MssqlCleanupHorizon)> {
        let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(boundary))) = &self.body
        else {
            return None;
        };
        Some((&self.source, boundary))
    }
}

impl crate::ObservationBody {
    pub(crate) fn task_allocation(&self) -> Option<&TaskSpaceObservation> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(point))) = self else { return None };
        Some(point)
    }
}

pub use telemetry::{
    cache_entry_memory_selection, columnstore_rowgroups_selection, full_text_populations_selection,
    page_task_holders_selection, page_wait_tasks_selection, page_wait_writers_selection,
    resource_pool_settings_selection, resource_pool_settings_selector, table_memory_selection,
};

impl From<MssqlExtendedEventsSnapshot> for EngineFact {
    fn from(snapshot: MssqlExtendedEventsSnapshot) -> Self {
        MssqlFact::ExtendedEvents(Box::new(snapshot)).into()
    }
}

impl From<crate::telemetry::MssqlReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: crate::telemetry::MssqlReadableSecondaryRecoveryPoint) -> Self {
        MssqlFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
}
