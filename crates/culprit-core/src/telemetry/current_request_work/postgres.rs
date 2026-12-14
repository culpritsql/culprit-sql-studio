//! Bind a native COPY observation to its checked request and source.
use culprit_model::error::Result;

use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;

pub fn bind_postgres_copy(
    point: PostgresCopyWorkObservation,
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, point.key()?, point)
}
