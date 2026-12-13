//! One bounded interpretation of the shared replay policy; families own admission and every message.
use crate::telemetry::RecordedOperationalRead;
use culprit_model::Result;
use culprit_model::i18n::Message;
use culprit_protocol::capture_history::MAX_RECORDED_OPERATIONAL_READS;
pub(super) fn explain<'a, R>(
    originals: impl IntoIterator<Item = &'a RecordedOperationalRead>,
    interpret: fn(&RecordedOperationalRead) -> Result<R>,
    unavailable: fn(&Message) -> R,
    invalid: Message,
    overflow: impl FnOnce(usize, usize) -> Message,
) -> Option<Vec<R>> {
    // Inspect all raw entries before the display cap, so a later conflict cannot leave a measured survivor.
    let entries = RecordedOperationalRead::replay(originals);
    explain_entries(entries, interpret, unavailable, invalid, overflow)
}

pub(super) fn explain_entries<R>(
    entries: Vec<Result<&RecordedOperationalRead>>,
    interpret: fn(&RecordedOperationalRead) -> Result<R>,
    unavailable: fn(&Message) -> R,
    invalid: Message,
    overflow: impl FnOnce(usize, usize) -> Message,
) -> Option<Vec<R>> {
    let count = entries.len();
    if count == 0 {
        return None;
    }
    let mut reports = entries
        .into_iter()
        .take(MAX_RECORDED_OPERATIONAL_READS)
        .map(|entry| entry.and_then(interpret).unwrap_or_else(|_| unavailable(&invalid)))
        .collect::<Vec<_>>();
    if count > MAX_RECORDED_OPERATIONAL_READS {
        reports.push(unavailable(&overflow(MAX_RECORDED_OPERATIONAL_READS, count)));
    }
    Some(reports)
}

#[cfg(test)]
mod tests;
