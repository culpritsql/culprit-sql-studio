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
            Self::ManagedInstanceResources(resources) => resources.read().description.target.engine(),
            Self::MemoryClerks(clerks) => clerks.original().read().description.target.engine(),
            Self::HyperscaleLogComponents(components) => components.original().read().description.target.engine(),
            Self::PoolSettings(pool) => pool.read().description.target.engine(),
            Self::PageServerReads(reads) => reads.engine.clone(),
            Self::WaitCounters(counters) => counters.engine.clone(),
        };
        if carried != owner {
            return Err(culprit_model::error_detail::DeliveryProblem::InvalidContract.error());
        }
        Ok(owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::telemetry::WaitCounterSnapshot;
    use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadReport};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};
    use culprit_protocol::{ObservationReadContext, reports::wait_counter_report::WaitCounterReport};

    #[test]
    fn page_server_reads_and_wait_counters_reject_foreign_engine_captures() {
        let make_page_reads = |engine: culprit_model::EngineId| {
            MssqlCapturedAnalysis::PageServerReads(LocalPageServerReads {
                engine,
                report: Box::new(PageServerReadReport {
                    source: "query_store".into(),
                    availability: Some(PageServerReadAvailability::NotApplicable),
                    read_complete: true,
                    selected_rows: Some(0),
                    observed_rows: 0,
                    presentation_limited: false,
                    source_state: None,
                    source_reason: None,
                    title: culprit_model::i18n::ReportText::display_only(String::new()),
                    summary: String::new(),
                    limitations: vec![],
                    entries: vec![],
                    runtime_read: None,
                    reference_coverage: None,
                    definition_read: None,
                }),
                history_from: "2026-01-01T00:00:00Z".into(),
                history_until: "2026-01-01T01:00:00Z".into(),
                population_membership: None,
                collected_from: "2026-01-01T01:00:00Z".into(),
                collected_until: "2026-01-01T01:00:01Z".into(),
                bytes_read: 0,
            })
        };
        assert_eq!(make_page_reads(MSSQL.clone()).captured_engine().unwrap(), MSSQL);
        assert!(make_page_reads(POSTGRES.clone()).captured_engine().is_err());
        assert!(make_page_reads(MYSQL.clone()).captured_engine().is_err());

        let make_wait_counters = |engine: culprit_model::EngineId| {
            let context = ObservationReadContext::Collector {
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            };
            MssqlCapturedAnalysis::WaitCounters(Box::new(LocalWaitCounters {
                engine,
                read: Box::new(WaitCounterSnapshot {
                    pool_current: None,
                    context: Some(context.clone()),
                    sources: vec![],
                    observations: vec![],
                    read_complete: true,
                }),
                report: Box::new(WaitCounterReport {
                    context: Some(context),
                    sources: vec![],
                    read_complete: true,
                    native_rows: 0,
                    observed_rows: 0,
                    presented_rows: 0,
                    entries_limited: false,
                    title: culprit_model::i18n::ReportText::display_only(String::new()),
                    summary: String::new(),
                    limitations: vec![],
                    entries: vec![],
                }),
                references: vec![],
                collected_from: "2026-01-01T00:00:00Z".into(),
                collected_until: "2026-01-01T00:00:01Z".into(),
                bytes_read: 0,
            }))
        };
        assert_eq!(make_wait_counters(MSSQL.clone()).captured_engine().unwrap(), MSSQL);
        assert!(make_wait_counters(POSTGRES).captured_engine().is_err());
        assert!(make_wait_counters(MYSQL).captured_engine().is_err());
    }
}
