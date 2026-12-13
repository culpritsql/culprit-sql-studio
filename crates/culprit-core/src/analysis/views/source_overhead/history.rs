//! Historical acquisition summaries are reworded without joining any current database/workload identity.
use crate::{
    HistoricalSourceOverhead, MAX_RECORDED_SOURCE_ACQUISITIONS, RecordedSourceAcquisition, SnapshotDraft as Snapshot,
    source_acquisition_positions,
};
use culprit_model::{i18n::MessageValue, message};

pub(super) fn explain(snapshot: &Snapshot) -> Vec<HistoricalSourceOverhead> {
    let originals = snapshot.source_acquisitions_vec();
    let positions = source_acquisition_positions(&originals);
    let count = positions.len();
    let mut reports = positions
        .into_iter()
        .take(MAX_RECORDED_SOURCE_ACQUISITIONS)
        .map(|position| {
            let Ok(position) = position else { return invalid() };
            match &originals[position] {
                RecordedSourceAcquisition::Unavailable { reason } => {
                    HistoricalSourceOverhead::Unavailable { reason: reason.render() }
                }
                RecordedSourceAcquisition::Captured { original } if original.is_saveable() => {
                    crate::analysis::source_overhead::explain_recorded(original)
                        .map(|report| HistoricalSourceOverhead::Available {
                            manifest_sha256: original.manifest_sha256.clone(),
                            report: Box::new(report),
                        })
                        .unwrap_or_else(|_| invalid())
                }
                _ => invalid(),
            }
        })
        .collect::<Vec<_>>();
    if count > MAX_RECORDED_SOURCE_ACQUISITIONS {
        reports.push(HistoricalSourceOverhead::Unavailable {
            reason: message!(
                "view.source_overhead.history_overflow",
                shown = MessageValue::Digits(MAX_RECORDED_SOURCE_ACQUISITIONS.to_string()),
                recorded = MessageValue::Digits(count.to_string())
            )
            .render(),
        });
    }
    reports
}
fn invalid() -> HistoricalSourceOverhead {
    HistoricalSourceOverhead::Unavailable { reason: message!("view.source_overhead.invalid_saved").render() }
}
#[cfg(test)]
mod tests;
