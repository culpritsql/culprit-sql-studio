use super::*;

pub(super) fn captured(analysis: culprit_workspace::MssqlCapturedAnalysis) -> Result<Value> {
    use culprit_workspace::MssqlCapturedAnalysis;
    Ok(match analysis {
        MssqlCapturedAnalysis::ManagedInstanceResources(analysis) => {
            culprit_workspace::presentation::waits::wire::managed_instance_resources::captured(&analysis)
        }
        MssqlCapturedAnalysis::PageServerReads(analysis) => {
            culprit_workspace::presentation::waits::wire::page_server_reads::captured(&analysis)?
        }
        MssqlCapturedAnalysis::MemoryClerks(analysis) => memory_clerks::captured(&analysis)?,
        MssqlCapturedAnalysis::HyperscaleLogComponents(analysis) => hyperscale_log_components::captured(&analysis)?,
        MssqlCapturedAnalysis::PoolSettings(analysis) => {
            culprit_workspace::presentation::waits::wire::pool_settings::captured(&analysis)?
        }
        MssqlCapturedAnalysis::WaitCounters(analysis) => {
            culprit_workspace::presentation::waits::wire::wait_counters::captured(&analysis)?
        }
    })
}
