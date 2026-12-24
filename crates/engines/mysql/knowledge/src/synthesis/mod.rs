//! MySQL retained-evidence qualification helpers over typed MySQL/model observations.
use culprit_model::{
    MeasurementScope, ObservationBounds, Result, SharedResourceIdentity, error_detail::DeliveryProblem, locate_error,
    workload::StatementRuntimeDistribution,
};

use crate::session_memory::{SessionMemoryObservation, valid_instance};

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

/// Require the same instance and both native clocks when qualifying a retained allocation.
pub fn verify_session_memory(
    instance: &SharedResourceIdentity,
    bounds: &ObservationBounds,
    observation: &SessionMemoryObservation,
) -> Result<()> {
    if !valid_instance(instance) || !observation.belongs_to(instance, bounds) {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

fn in_database_window(bounds: &ObservationBounds, point: &StatementRuntimeDistribution) -> bool {
    point.scope == MeasurementScope::Database && bounds.contains(point.observed_at.as_str())
}

/// Only a database read can publish a runtime distribution, on the same clock used during replay.
pub fn accepts_runtime_distribution<D>(
    target: &culprit_protocol::CollectionTarget,
    snapshot: &culprit_protocol::StateSnapshotDescription<D>,
    point: &StatementRuntimeDistribution,
) -> bool {
    target.database().is_some()
        && target.engine() == crate::ID
        && snapshot.observation_bounds().is_some_and(|bounds| in_database_window(&bounds, point))
}

/// Verify that a retained MySQL runtime-distribution point is database-scoped and observed inside
/// the capture's bounds.
pub fn verify_runtime_distribution_bounds(
    bounds: &ObservationBounds,
    point: &StatementRuntimeDistribution,
) -> Result<()> {
    if !in_database_window(bounds, point) {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::verify_session_memory;
    use crate::session_memory::{SessionMemoryContext, SessionMemoryObservation};
    use culprit_model::{NativeActivityIdentity, NativeIdentity, ObservationBounds};

    fn sample_observation(observed_at: &str, context_at: Option<&str>) -> SessionMemoryObservation {
        SessionMemoryObservation {
            source: "session-memory".into(),
            identity: NativeIdentity::new("thread-7"),
            observed_at: observed_at.into(),
            session: NativeActivityIdentity { id: "42".into(), generation: "1".into() },
            tracking_enabled: true,
            current_bytes: Some("1024".into()),
            controlled_current_bytes: None,
            high_water_bytes: None,
            controlled_high_water_bytes: None,
            current_context: context_at.map(|at| SessionMemoryContext {
                request: NativeActivityIdentity { id: "1".into(), generation: "10".into() },
                observed_at: at.into(),
                database: None,
                query_hash: None,
            }),
            native_properties: BTreeMap::new(),
        }
    }

    #[test]
    fn session_memory_bounds_enforce_both_observation_and_current_context_timestamps() {
        let instance =
            crate::instance::resource(crate::reads::Flavor::Mysql, "b4571c74-3001-4000-8000-000000000001").unwrap();
        let bounds = ObservationBounds::new("2026-10-01T10:00:00Z", "2026-10-01T10:05:00Z").unwrap();
        assert!(verify_session_memory(&instance, &bounds, &sample_observation("2026-10-01T10:02:00Z", None)).is_ok());
        assert!(
            verify_session_memory(
                &instance,
                &bounds,
                &sample_observation("2026-10-01T10:02:00Z", Some("2026-10-01T10:03:00Z")),
            )
            .is_ok()
        );
        assert!(verify_session_memory(&instance, &bounds, &sample_observation("2026-10-01T09:59:59Z", None)).is_err());
        assert!(
            verify_session_memory(
                &instance,
                &bounds,
                &sample_observation("2026-10-01T10:02:00Z", Some("2026-10-01T10:06:00Z")),
            )
            .is_err()
        );
    }
}
