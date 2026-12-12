//! Bind a native COPY observation to its checked request and source.
use super::{CollectionDescription, CurrentRequestWorkProfile, request_work_fits_source};
use crate::Result;

use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;

pub fn postgres_copy_fits_source(point: &PostgresCopyWorkObservation, source: &CollectionDescription) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::PostgresCopy, source, point)
}

pub fn bind_postgres_copy(
    point: PostgresCopyWorkObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, point.key()?, point)
}
