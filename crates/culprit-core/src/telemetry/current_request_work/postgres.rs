//! Bind a native COPY observation to its checked request and source.
use super::{
    CollectionDescription, CurrentRequestWorkProfile, EngineId, FocusedRequestResult, NativeReadContext,
    request_work_fits_source, request_work_matches_result,
};
use crate::Result;

pub use culprit_postgres_knowledge::request_work::{
    PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress, copy::PostgresCopyWorkObservation,
};
pub(super) const ENGINE: EngineId = culprit_postgres_portable::ID;

pub fn postgres_copy_fits_source(point: &PostgresCopyWorkObservation, source: &CollectionDescription) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::PostgresCopy, source, |context, result| {
        postgres_copy_matches_result(point, context, result)
    })
}

pub(crate) fn postgres_copy_matches_result(
    point: &PostgresCopyWorkObservation,
    context: &NativeReadContext,
    result: &FocusedRequestResult,
) -> bool {
    request_work_matches_result(
        point.is_valid(),
        ENGINE,
        &point.database,
        &point.actor,
        &point.statement_identity,
        &point.observed_at,
        context,
        result,
    )
}

pub fn bind_postgres_copy(
    point: PostgresCopyWorkObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, point.key()?, point)
}
