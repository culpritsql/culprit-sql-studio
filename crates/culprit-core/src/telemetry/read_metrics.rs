//! Bind native session authority and its display projection to shared read accounting.

mod mssql;
pub use mssql::{MssqlQualificationReadWork, MssqlSessionReadWork, NativeSessionReadWork, ReadPhaseAccounting};

pub type ReadWorkMetrics = culprit_protocol::read_metrics::ReadWorkMetrics<NativeSessionReadWork>;
pub type NativeSessionSummary = <NativeSessionReadWork as culprit_protocol::read_metrics::NativeWork>::Summary;
pub type ReadWorkSummary = culprit_protocol::read_metrics::ReadWorkSummary<NativeSessionSummary>;

/// Whether a failed read stopped at its engine's capability check, before it opened any dataset.
/// An engine without such a check keeps the original.
pub fn only_probed_profile(
    engine: &culprit_model::EngineId,
    metrics: &ReadWorkMetrics,
    first: &culprit_protocol::ReadConnectionPhase,
    code: culprit_model::ErrorCode,
) -> bool {
    crate::engines::native_spec_for_id(engine).source_scope().only_probed_profile(metrics, first, code)
}

#[cfg(test)]
mod pre_dispatch {
    mod tests;
}
#[cfg(test)]
mod tests;
