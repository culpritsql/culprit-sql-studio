//! Historical acquisition summaries are reworded without joining any current database/workload identity.
use culprit_check_kit::acquisition::ExplainNativeWork;
use culprit_model::{i18n::MessageValue, message};
use culprit_protocol::{
    read_metrics::NativeSummary,
    source_overhead::{
        HistoricalSourceOverhead, MAX_RECORDED_SOURCE_ACQUISITIONS, RecordedSourceAcquisition, SourceAcquisitionSeal,
    },
};
use serde::Serialize;

pub fn history<'a, Summary>(
    records: impl IntoIterator<Item = &'a RecordedSourceAcquisition<Summary>>,
) -> Vec<HistoricalSourceOverhead<Summary>>
where
    Summary: NativeSummary + ExplainNativeWork + Serialize + Clone + PartialEq + 'a,
{
    let originals = RecordedSourceAcquisition::replay(records);
    let count = originals.len();
    let mut reports = originals
        .into_iter()
        .take(MAX_RECORDED_SOURCE_ACQUISITIONS)
        .map(|record| {
            let Ok(record) = record else { return invalid() };
            match record {
                RecordedSourceAcquisition::Unavailable { reason } => {
                    HistoricalSourceOverhead::Unavailable { reason: reason.clone().into() }
                }
                RecordedSourceAcquisition::Captured { read: original }
                    if original.seal == SourceAcquisitionSeal::Sealed =>
                {
                    super::explain_recorded(original)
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
            .into(),
        });
    }
    reports
}
fn invalid<Summary>() -> HistoricalSourceOverhead<Summary> {
    HistoricalSourceOverhead::Unavailable { reason: message!("view.source_overhead.invalid_saved").into() }
}

#[cfg(test)]
mod tests;
