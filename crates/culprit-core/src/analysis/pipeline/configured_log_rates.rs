use super::{admit_explanation, t};
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::configured_log_rates::ConfiguredLogRateReport>> {
    snapshot.pressure.as_ref()?.native.configured_log_rates.as_ref()?;
    let result = crate::analysis::configured_log_rates::explain_snapshot(snapshot).and_then(|report| {
        report
            .map(Box::new)
            .ok_or_else(|| culprit_model::error::Error::invalid(t!("view.configured_log_rates.invalid")))
    });
    admit_explanation(
        snapshot,
        culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE.into(),
        culprit_model::message!("view.configured_log_rates.invalid"),
        result,
    )
}
