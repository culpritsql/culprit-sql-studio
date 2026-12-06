//! SQL Server page-server facts used in Core's capture and saved-plan adapters.

pub use culprit_mssql_portable::plan::page_server_io::{
    PlanPageServerIo, PlanPageServerIoBuilder, PlanPageServerIoIssue, PlanPageServerMetric, PlanPageServerThread,
};

#[cfg(test)]
mod tests;
