use super::{
    DerivedCausalRoleKind, DerivedIncidentQuery, DerivedQueryIdentity, OriginalProjection, PageTaskHolderExplanation,
    PageTaskHolderReport, Result, TelemetryRecord, actor, invalid, queries,
};
use crate::evidence::NativeProjection;
use culprit_model::locate_error;
use culprit_mssql::request_work::page_waits::{
    PageWaitRelation, PageWaitRequestState, holders::PageTaskHolderRelation, writers::PageWriterTargetState,
};

pub(in crate::retained_synthesis::checks_synthesis) fn holder(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    report: &PageTaskHolderReport,
    entry: &PageTaskHolderExplanation,
) -> Result<Option<DerivedIncidentQuery>> {
    if report.target_state != Some(PageWriterTargetState::CurrentMapped)
        || entry.request_state != PageWaitRequestState::SameStatement
        || entry.wait_state != PageWaitRelation::OriginalObserved
        || entry.relation != PageTaskHolderRelation::QualifiedRequest
    {
        return Ok(None);
    }
    let Some(request) = &entry.request else { return Err(locate_error!(invalid())) };
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHolders(
                observation,
            ))),
        ..
    }) = &original.records().get(position).ok_or_else(|| locate_error!(invalid()))?.row().record
    else {
        return Err(locate_error!(invalid()));
    };
    let point = match entry.bound {
        culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderBound::Before => &observation.before,
        culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderBound::After => &observation.after,
    };
    let native = point
        .holder
        .request
        .as_ref()
        .filter(|native| native.key == *request)
        .ok_or_else(|| locate_error!(invalid()))?;
    let caller = queries::qualified_caller(native, &original.reference(position)?);
    actor(
        original,
        position,
        DerivedQueryIdentity::Activity { actor: request.clone(), statement: None },
        DerivedCausalRoleKind::NativeReportedTaskHolder,
        caller,
    )
    .map(Some)
}
