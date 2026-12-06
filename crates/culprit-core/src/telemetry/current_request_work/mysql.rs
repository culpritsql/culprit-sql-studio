//! Native MySQL Performance Schema statement and stage events retain parentage without implying completion.
use super::{
    CollectionDescription, CurrentRequestWorkProfile, EngineId, FocusedRequestResult, NativeReadContext, Observation,
    request_work_fits_source, request_work_matches_result,
};
use crate::{Result, SourceId};
use culprit_protocol::CollectionStop;

pub(super) const ENGINE: EngineId = crate::engine_ids::MYSQL;

pub use culprit_mysql_knowledge::request_work::{
    MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageEvent, MysqlStageObservation,
    MysqlStageUnavailable,
};

pub fn mysql_request_work_fits_source(
    point: &MysqlCurrentRequestWorkObservation,
    source: &CollectionDescription,
) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::MysqlStatementEvent, source, |context, result| {
        mysql_request_work_matches_result(point, context, result)
    })
}

pub(crate) fn mysql_request_work_matches_result(
    point: &MysqlCurrentRequestWorkObservation,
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

pub fn bind_mysql_request_work(
    point: MysqlCurrentRequestWorkObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    let key = point.key()?;
    let obs = crate::Observation::engine_sample(
        source,
        key,
        crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::CurrentRequestWork(Box::new(point))),
    );
    if !obs.is_valid() {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(obs)
}
