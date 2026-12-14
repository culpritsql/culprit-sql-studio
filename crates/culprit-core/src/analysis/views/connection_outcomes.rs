//! Attach connection outcomes to their scan namespace without inferring a missing owner.
use crate::ConnectionOutcomeSnapshot;
use culprit_model::{Result, locate_error, t};
use culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport;

/// An ordinary scan may display independently retained facts when its own namespace is unknown. It never gains
/// attribution from that display; known contradictions are rejected by the same comparison used for findings.
pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<ConnectionOutcomeReport>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.connection_outcomes.as_deref())
    else {
        return Ok(None);
    };
    match snapshot.compare_target_namespace(&read.target) {
        culprit_model::time::Comparison::Compatible => explain(read, true).map(Some),
        culprit_model::time::Comparison::Incompatible(culprit_model::time::ComparisonReason::UnknownIdentity) => {
            explain(read, true).map(|mut report| {
                report.limitations.push(t!("view.observations.limit.namespace"));
                Some(report)
            })
        }
        _ => Err(locate_error!(culprit_model::error::Error::invalid(t!("view.connection_outcomes.invalid")))),
    }
}

pub(crate) fn explain_recorded(input: crate::evidence::OperationalRows<'_>) -> Result<ConnectionOutcomeReport> {
    let snapshot = ConnectionOutcomeSnapshot::from_source(input.source, input.observations.iter().copied())?;
    explain(&snapshot, input.read_complete)
}

pub fn explain(snapshot: &ConnectionOutcomeSnapshot, read_complete: bool) -> Result<ConnectionOutcomeReport> {
    culprit_checks::views::connection_outcomes::explain(
        snapshot.originals(),
        read_complete,
        crate::connection_outcomes::profiles(snapshot.target.engine()),
    )
}

#[cfg(test)]
pub(crate) mod tests;
