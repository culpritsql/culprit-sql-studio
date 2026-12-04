use culprit_core::{
    ObservationBody,
    facts::{EngineFact, PostgresFact},
    telemetry::*,
};
use culprit_model::{Result, format, locate_error, t};

pub(crate) fn try_apply(
    answer: &ReadableSecondaryRecoveryAnswer,
    body: &ObservationBody,
    report: &mut ReadableSecondaryRecoveryReport,
) -> Option<Result<BlockingRequestState>> {
    let ObservationBody::Engine(EngineFact::Postgres(PostgresFact::ReadableSecondaryRecovery(point))) = body else {
        return None;
    };
    if !point.matches_answer(answer) {
        return Some(Err(locate_error!(CollectionStop::InvalidPage.error())));
    }
    report.readers = point.native_blocking_readers();
    report.conflict_changes = match point.conflict_changes() {
        Ok(changes) => changes,
        Err(err) => return Some(Err(err)),
    };
    if point.before.is_some() && point.after.is_some() {
        report.summary = t!("view.secondary_recovery.postgres.summary");
        report.investigation = t!("view.secondary_recovery.postgres.action");
        report.limitations.push(t!("view.secondary_recovery.postgres.limit"));
        for change in &report.conflict_changes {
            report.limitations.push(match change {
                RecoveryConflictChange::Observed { kind, from, until, reset_at, change, .. } => t!(
                    "view.secondary_recovery.delta",
                    counter = kind.native_name(),
                    count = format::digits(change.clone()),
                    from = from.as_str(),
                    until = until.as_str(),
                    reset = reset_at.as_str()
                ),
                RecoveryConflictChange::Unavailable { kind, .. } => {
                    t!("view.secondary_recovery.delta_unavailable", counter = kind.native_name())
                }
            });
        }
    }
    Some(Ok(point.request_end))
}
