//! Bind the qualified SQL Server request observation to its original typed read.
use super::{
    CollectionDescription, CurrentRequestWorkProfile, EngineId, FocusedRequestResult, NativeReadContext, Observation,
    request_work_fits_source, request_work_matches_result,
};
use crate::{Result, SourceId};
use culprit_protocol::CollectionStop;

pub(super) const ENGINE: EngineId = culprit_mssql::ID;
pub use culprit_mssql::request_work::original::{
    MAX_CURRENT_REQUEST_WORK_PLAN_BYTES, MssqlCurrentRequestPlan, MssqlCurrentRequestWork,
    MssqlCurrentRequestWorkObservation,
};
pub use culprit_mssql::request_work::{MssqlCurrentPlanUnavailable, mssql_request_statement_identity};

pub fn mssql_request_work_fits_source(
    point: &MssqlCurrentRequestWorkObservation,
    source: &CollectionDescription,
) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::MssqlRequest, source, |context, result| {
        mssql_request_work_matches_result(point, context, result)
    })
}

pub(crate) fn mssql_request_work_matches_result(
    point: &MssqlCurrentRequestWorkObservation,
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
    ) && point.work.fits_context(context)
}

pub fn mssql_request_work_observation(
    point: MssqlCurrentRequestWorkObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    let key = point.key()?;
    let obs = crate::Observation::engine_sample(
        source,
        key,
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(Box::new(point))),
    );
    if !obs.is_valid() {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(obs)
}
