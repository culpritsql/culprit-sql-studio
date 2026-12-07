use super::*;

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

    #[cfg(feature = "collector")]
    pub(super) fn captured_engine(&self) -> Option<culprit_core::EngineId> {
        match self {
            Self::ManagedInstanceResources(resources) => Some(resources.read().description.target.engine()),
            Self::MemoryClerks(clerks) => Some(clerks.original().read().description.target.engine()),
            Self::HyperscaleLogComponents(components) => Some(components.original().read().description.target.engine()),
            Self::PoolSettings(pool) => Some(pool.read().description.target.engine()),
            Self::PageServerReads(_) | Self::WaitCounters(_) => None,
        }
    }
}
