//! Fresh reanalysis of canonical local query-history originals, explained by the engine that declares the report.
use culprit_core::EngineReport;
use culprit_model::{EngineId, Result, error_detail::DeliveryProblem, workload::RuntimePopulationMembership};

#[derive(Debug)]
pub struct LocalOwnQueryHistory {
    pub(super) engine: EngineId,
    pub(super) report: Box<EngineReport>,
    pub(super) history_from: String,
    pub(super) history_until: String,
    pub(super) population_membership: Option<RuntimePopulationMembership>,
    pub(super) collected_from: String,
    pub(super) collected_until: String,
    pub(super) bytes_read: u64,
}

impl LocalOwnQueryHistory {
    pub fn report(&self) -> &EngineReport {
        &self.report
    }
    /// The original native history window, not elapsed collection or verification work.
    pub fn history_from(&self) -> &str {
        &self.history_from
    }
    pub fn history_until(&self) -> &str {
        &self.history_until
    }
    /// Original source semantics only; absent metadata establishes no complete native catalog.
    pub fn population_membership(&self) -> Option<&RuntimePopulationMembership> {
        self.population_membership.as_ref()
    }
    pub fn collected_from(&self) -> &str {
        &self.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.collected_until
    }
    /// Local manifest/artifact bytes actually verified. This is neither native I/O nor source CPU work.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub(super) fn captured_engine(&self) -> Result<EngineId> {
        let Some(declared) = self.report.query_history_declaration() else {
            return Err(DeliveryProblem::InvalidContract.error());
        };
        if declared.engine != self.engine {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(self.engine.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_mssql::own_reports::MssqlReport;
    use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadReport};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};

    #[test]
    fn query_history_reports_reject_foreign_engine_captures() {
        let make_page_reads = |engine: EngineId| LocalOwnQueryHistory {
            engine,
            report: Box::new(EngineReport::Mssql(MssqlReport::PageServerReads(Box::new(PageServerReadReport {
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
            })))),
            history_from: "2026-01-01T00:00:00Z".into(),
            history_until: "2026-01-01T01:00:00Z".into(),
            population_membership: None,
            collected_from: "2026-01-01T01:00:00Z".into(),
            collected_until: "2026-01-01T01:00:01Z".into(),
            bytes_read: 0,
        };
        assert_eq!(make_page_reads(MSSQL.clone()).captured_engine().unwrap(), MSSQL);
        assert!(make_page_reads(POSTGRES.clone()).captured_engine().is_err());
        assert!(make_page_reads(MYSQL.clone()).captured_engine().is_err());
    }
}
