//! The tiles that rest on facts only one engine has.

use crate::engines::OperationalDashboard;
use culprit_check_kit::own_policies::DashboardPolicy;
use culprit_checks::views::dashboard::health::OperationalTiles;

pub trait NativeSections: Send + Sync {
    /// `None` if the shared readings fill every tile.
    fn own_tiles(&self, _input: &OperationalDashboard<'_>) -> Option<OperationalTiles> {
        None
    }
}

impl NativeSections for super::Portable {}

impl OperationalDashboard<'_> {
    pub(crate) fn tiles(&self) -> OperationalTiles {
        let engine = self.source.engine();
        crate::native_spec(engine).sections().own_tiles(self).unwrap_or_else(|| {
            let policy = crate::own_policies(&engine.id()).dashboard.as_ref();
            self.readings.tiles(&self.findings, policy.unwrap_or(&DashboardPolicy::UNREADABLE))
        })
    }
}
