use super::*;
use culprit_model::error::Result;

use culprit_core::local_capture_analysis::MssqlCaptureAnalysis;
use culprit_mssql_portable::capture::LabelledSection;
#[derive(Debug)]
pub enum MssqlCapturedAnalysis {
    PageServerReads(Box<LocalPageServerReads>),
    PoolSettings(Box<LocalPoolSettings>),
}
impl MssqlCapturedAnalysis {
    pub(crate) fn kind(&self) -> MssqlCaptureAnalysis {
        match self {
            Self::PageServerReads(_) => MssqlCaptureAnalysis::PageServerReads,
            Self::PoolSettings(_) => MssqlCaptureAnalysis::Section(LabelledSection::PoolSettings),
        }
    }

    /// Every variant is SQL Server's own; a carried original read must name the same owner.
    pub(super) fn captured_engine(&self) -> Result<culprit_model::EngineId> {
        let owner = culprit_portable_roster::engine_ids::MSSQL;
        let carried = match self {
            Self::PoolSettings(pool) => pool.read().description.target.engine(),
            Self::PageServerReads(reads) => reads.engine.clone(),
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
    use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadReport};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};

    #[test]
    fn page_server_reads_reject_foreign_engine_captures() {
        let make_page_reads = |engine: culprit_model::EngineId| {
            MssqlCapturedAnalysis::PageServerReads(Box::new(LocalPageServerReads {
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
            }))
        };
        assert_eq!(make_page_reads(MSSQL.clone()).captured_engine().unwrap(), MSSQL);
        assert!(make_page_reads(POSTGRES.clone()).captured_engine().is_err());
        assert!(make_page_reads(MYSQL.clone()).captured_engine().is_err());
    }
}
