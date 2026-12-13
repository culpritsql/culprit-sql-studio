use super::*;
use culprit_model::error::Result;

use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;
#[derive(Debug)]
pub enum MssqlCapturedAnalysis {
    ManagedInstanceResources(Box<LocalManagedInstanceResources>),
    PageServerReads(LocalPageServerReads),
    MemoryClerks(LocalMemoryClerks),
    HyperscaleLogComponents(LocalHyperscaleLogComponents),
    PoolSettings(Box<LocalPoolSettings>),
    WaitCounters(Box<LocalWaitCounters>),
}
impl MssqlCapturedAnalysis {
    pub(super) fn kind(&self) -> MssqlCaptureAnalysis {
        match self {
            Self::PageServerReads(_) => MssqlCaptureAnalysis::PageServerReads,
            Self::MemoryClerks(_) => MssqlCaptureAnalysis::MemoryClerks,
            Self::HyperscaleLogComponents(_) => MssqlCaptureAnalysis::HyperscaleLogComponents,
            Self::PoolSettings(_) => MssqlCaptureAnalysis::PoolSettings,
            Self::WaitCounters(_) => MssqlCaptureAnalysis::WaitCounters,
            Self::ManagedInstanceResources(_) => MssqlCaptureAnalysis::ManagedInstanceResources,
        }
    }

    /// Every variant is SQL Server's own; a carried original read must name the same owner.
    pub(super) fn captured_engine(&self) -> Result<culprit_model::EngineId> {
        let owner = culprit_portable_roster::engine_ids::MSSQL;
        let carried = match self {
            Self::ManagedInstanceResources(resources) => Some(resources.read().description.target.engine()),
            Self::MemoryClerks(clerks) => Some(clerks.original().read().description.target.engine()),
            Self::HyperscaleLogComponents(components) => Some(components.original().read().description.target.engine()),
            Self::PoolSettings(pool) => Some(pool.read().description.target.engine()),
            Self::PageServerReads(_) | Self::WaitCounters(_) => None,
        };
        if carried.is_some_and(|engine| engine != owner) {
            return Err(culprit_model::error_detail::DeliveryProblem::InvalidContract.error());
        }
        Ok(owner)
    }
}
