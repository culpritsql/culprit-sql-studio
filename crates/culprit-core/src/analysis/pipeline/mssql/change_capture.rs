//! One saved-original replay policy, preserving distinct CDC and change-feed pure reports.
use super::recorded_operational;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &Snapshot) -> crate::ChangeCaptureReports {
    crate::ChangeCaptureReports { cdc: cdc(snapshot), change_feed: change_feed(snapshot) }
}
fn cdc(snapshot: &Snapshot) -> Option<Vec<crate::CdcReport>> {
    super::recorded_operational::explain(
        crate::facts::mssql::change_capture_originals(snapshot, crate::telemetry::MssqlChangeCaptureFamily::Cdc),
        crate::analysis::cdc::explain_recorded,
        crate::analysis::cdc::unavailable,
        crate::message!("view.change_capture.history.invalid"),
        overflow,
    )
}
fn change_feed(snapshot: &Snapshot) -> Option<Vec<crate::ChangeFeedReport>> {
    super::recorded_operational::explain(
        crate::facts::mssql::change_capture_originals(snapshot, crate::telemetry::MssqlChangeCaptureFamily::ChangeFeed),
        crate::analysis::change_feed::explain_recorded,
        crate::analysis::change_feed::unavailable,
        crate::message!("view.change_capture.history.invalid"),
        overflow,
    )
}
fn overflow(shown: usize, total: usize) -> crate::i18n::Message {
    crate::message!(
        "view.change_capture.history.limited",
        shown = crate::format::digits(shown.to_string()),
        total = crate::format::digits(total.to_string())
    )
}
#[cfg(test)]
mod tests;
