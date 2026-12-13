//! One saved-original replay policy, preserving distinct CDC and change-feed pure reports.
use crate::{
    SnapshotDraft as Snapshot,
    telemetry::{RecordedOperationalRead, cdc_from_capture, change_feed_from_capture},
};
use culprit_model::error::Result;
use culprit_mssql::operations::{
    cdc::{self, CdcReport},
    change_capture::MssqlChangeCaptureFamily,
    change_feed::{self, ChangeFeedReport},
};

pub(super) fn explain_cdc(snapshot: &Snapshot) -> Option<Vec<CdcReport>> {
    recorded(
        snapshot,
        MssqlChangeCaptureFamily::Cdc,
        |original| match original {
            RecordedOperationalRead::Captured { read } => cdc_from_capture(read),
            RecordedOperationalRead::Unavailable { reason } => Ok(cdc::unavailable(reason)),
        },
        cdc::unavailable,
    )
}

pub(super) fn explain_change_feed(snapshot: &Snapshot) -> Option<Vec<ChangeFeedReport>> {
    recorded(
        snapshot,
        MssqlChangeCaptureFamily::ChangeFeed,
        |original| match original {
            RecordedOperationalRead::Captured { read } => change_feed_from_capture(read),
            RecordedOperationalRead::Unavailable { reason } => Ok(change_feed::unavailable(reason)),
        },
        change_feed::unavailable,
    )
}

fn recorded<R>(
    snapshot: &Snapshot,
    family: MssqlChangeCaptureFamily,
    interpret: fn(&RecordedOperationalRead) -> Result<R>,
    unavailable: fn(&culprit_model::i18n::Message) -> R,
) -> Option<Vec<R>> {
    super::recorded_operational::explain(
        crate::facts::mssql::change_capture_originals(snapshot, family),
        interpret,
        unavailable,
        culprit_model::message!("view.change_capture.history.invalid"),
        overflow,
    )
}
fn overflow(shown: usize, total: usize) -> culprit_model::i18n::Message {
    culprit_model::message!(
        "view.change_capture.history.limited",
        shown = culprit_model::i18n::MessageValue::Digits(shown.to_string()),
        total = culprit_model::i18n::MessageValue::Digits(total.to_string())
    )
}
#[cfg(test)]
mod tests;
