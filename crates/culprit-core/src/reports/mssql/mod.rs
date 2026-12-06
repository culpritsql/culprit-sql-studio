//! SQL Server operational and diagnostic report DTOs.
pub mod page_wait_report;
pub use culprit_mssql::catalog::database_properties::{DatabasePropertiesReport, DatabasePropertyField};
pub use culprit_mssql::operations::table_memory::{TableMemoryOrigin, TableMemoryReport};
pub use culprit_mssql::operations::{
    cdc::CdcReport,
    change_capture::{ChangeCaptureHistory, ChangeCaptureReports},
    change_feed::ChangeFeedReport,
    full_text_populations::FullTextPopulationReport,
};
