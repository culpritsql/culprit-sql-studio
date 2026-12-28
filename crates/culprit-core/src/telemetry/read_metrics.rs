//! Bind native session authority and its display projection to shared read accounting.

#[cfg(not(engine_owns = "session_work"))]
mod no_session_work;
#[cfg(engine_owns = "session_work")]
mod session_work;
#[cfg(not(engine_owns = "session_work"))]
use no_session_work as session_work;
pub use session_work::NativeSessionReadWork;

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
    session_work::only_probed_profile(engine, metrics, first, code)
}

#[cfg(test)]
mod pre_dispatch {
    mod tests;
}
#[cfg(test)]
mod tests;
