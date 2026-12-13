//! Bind native session authority and its display projection to shared read accounting.

mod mssql;
pub use mssql::{MssqlQualificationReadWork, MssqlSessionReadWork, NativeSessionReadWork, ReadPhaseAccounting};

pub type ReadWorkMetrics = culprit_protocol::read_metrics::ReadWorkMetrics<NativeSessionReadWork>;
pub type ReadWorkSummary =
    culprit_protocol::read_metrics::ReadWorkSummary<culprit_mssql::resources::session_read::NativeSessionReadSummary>;

#[cfg(test)]
mod pre_dispatch {
    mod tests;
}
#[cfg(test)]
mod tests;
