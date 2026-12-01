//! PostgreSQL replication trend source and observation-bound checks.
use super::*;

pub(super) fn supports_channel_trend(engine: crate::Engine, source_name: &str) -> bool {
    engine == crate::Engine::Postgres && source_name == "postgres-replication"
}

pub(super) fn row_within_snapshot_bounds(source: &CollectionDescription, observed_at: Option<&str>) -> bool {
    if source.target.engine() != crate::Engine::Postgres {
        return true;
    }
    let Some(header) = source.observation.snapshot() else { return false };
    let Some(at) = observed_at else { return false };
    ObservationBounds::new(&header.observed_from, &header.observed_until).is_some_and(|bounds| bounds.contains(at))
}
