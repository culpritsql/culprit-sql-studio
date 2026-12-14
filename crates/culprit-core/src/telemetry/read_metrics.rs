//! Bind native session authority and its display projection to shared read accounting.

mod mssql;
pub use mssql::{MssqlQualificationReadWork, MssqlSessionReadWork, NativeSessionReadWork, ReadPhaseAccounting};

pub type ReadWorkMetrics = culprit_protocol::read_metrics::ReadWorkMetrics<NativeSessionReadWork>;
pub(crate) type NativeSessionSummary = <NativeSessionReadWork as culprit_protocol::read_metrics::NativeWork>::Summary;
pub type ReadWorkSummary = culprit_protocol::read_metrics::ReadWorkSummary<NativeSessionSummary>;

#[cfg(test)]
mod pre_dispatch {
    mod tests;
}
#[cfg(test)]
mod tests;
