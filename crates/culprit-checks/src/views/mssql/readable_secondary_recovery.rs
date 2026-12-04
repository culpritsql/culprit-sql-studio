use culprit_core::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{Result, locate_error, t};

pub(crate) fn try_apply(
    answer: &ReadableSecondaryRecoveryAnswer,
    body: &ObservationBody,
    report: &mut ReadableSecondaryRecoveryReport,
) -> Option<Result<BlockingRequestState>> {
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(point))) = body else {
        return None;
    };
    if !point.matches_answer(answer) {
        return Some(Err(locate_error!(CollectionStop::InvalidPage.error())));
    }
    report.readers = point.native_blocking_readers();
    if point.before.is_some() && point.after.is_some() {
        report.summary = t!("view.secondary_recovery.mssql.summary");
        report.investigation = t!("view.secondary_recovery.mssql.action");
    }
    Some(Ok(point.request_end))
}
