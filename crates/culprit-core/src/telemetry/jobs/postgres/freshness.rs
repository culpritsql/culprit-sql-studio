//! Bind native freshness points to their authenticated capture and original receipt.
use super::*;

pub fn timescale_freshness_point<'a>(
    source: &CollectionDescription,
    row: &'a crate::Observation,
) -> Option<&'a TimescaleContinuousAggregate> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
    } = &source.observation
    else {
        return None;
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        crate::facts::PostgresFact::TimescaleContinuousAggregate(point),
    )) = &row.body
    else {
        return None;
    };
    (timescale_metadata_matches_source(metadata, source, snapshot)
        && timescale_metadata_accepts(metadata, snapshot, row)
        && row.key == point.key().ok()?
        && point.objective().is_some())
    .then_some(point)
}
