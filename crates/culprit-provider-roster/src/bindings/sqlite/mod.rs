//! Compose settled SQLite file reads using the admitted host interfaces.
mod capture;
#[cfg(test)]
mod played;
mod recipes;
mod snapshot;
#[cfg(test)]
mod tests;
use crate::ProviderDeclaration;
use culprit_core::{LiveState, SnapshotAcquisition};
use culprit_model::{Engine, error::Result, snapshot_options::SnapshotOptions};
use culprit_portable_roster::BuiltinPlan as Plan;

use culprit_sqlite_host::SqliteHost;

pub fn declaration() -> ProviderDeclaration {
    SqliteBinding::declaration(recipes::declarations(), Vec::new(), None, None)
}

impl crate::adapter::Projection for SqliteHost {
    const SCAN_BUDGET: Self::ScanBudget = ();

    fn snapshot(input: Self::Acquisition, _: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(input)
    }

    fn plan(owner: Engine, plan: Self::Plan) -> Result<Plan> {
        let owner = owner.id();
        let registration = culprit_portable_roster::PLAN_REGISTRATIONS
            .iter()
            .find(|registration| registration.id == &owner)
            .ok_or(culprit_model::EngineRefusal::ParserNotInstalled { id: owner })?;
        let scope = culprit_plans::PlanScope { registrations: std::slice::from_ref(registration), admission: None };
        culprit_plans::finish_in(Plan::new(plan)?, scope)
    }

    fn sessions(_: Engine, input: Self::Live) -> Result<LiveState> {
        match input {}
    }
}

type SqliteBinding = crate::adapter::Adapter<SqliteHost>;

impl crate::ProviderReads for SqliteBinding {}

#[async_trait::async_trait]
impl crate::Provider for SqliteBinding {
    fn as_telemetry(&self) -> Option<&dyn crate::TelemetryProvider> {
        Some(self)
    }
}
