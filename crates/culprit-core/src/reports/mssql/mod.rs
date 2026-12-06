//! SQL Server operational and diagnostic report DTOs.
pub mod page_wait_report;
pub use culprit_mssql::catalog::database_properties::{DatabasePropertiesReport, DatabasePropertyField};
