use super::{admit_explanation, t};
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport>> {
    snapshot.pressure.as_ref()?.native.connection_outcomes.as_ref()?;
    let result = crate::analysis::connection_outcomes::explain_snapshot(snapshot).and_then(|report| {
        report.map(Box::new).ok_or_else(|| culprit_model::error::Error::invalid(t!("view.connection_outcomes.invalid")))
    });
    admit_explanation(
        snapshot,
        crate::source_id::SESSIONS.into(),
        culprit_model::message!("view.connection_outcomes.invalid"),
        result,
    )
}

#[cfg(test)]
mod tests;
