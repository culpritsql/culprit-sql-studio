//! Live data attached to a portable per-database dashboard.

#[cfg(test)]
export_bindings!(DashboardLive,);

use culprit_model::reports::dashboard::Dashboard;
use serde::Serialize;
use ts_rs::TS;

/// A live refresh of an existing dashboard. The scan's identity, window and other tiles stay together.
#[derive(Serialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct DashboardLive {
    pub dashboard: Dashboard,
    pub live: Option<crate::LiveState>,
    pub error: Option<culprit_model::error::Error>,
}
