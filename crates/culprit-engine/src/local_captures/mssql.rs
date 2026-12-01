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
}
