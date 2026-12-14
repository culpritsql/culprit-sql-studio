//! Bind the operational row to its original recovery focus before interpreting the reader.
use super::{AnswerCapture, Explanation, Result, invalid};
use crate::telemetry::ReadableSecondaryRecoveryAnswer;
use culprit_checks::views::secondary_recovery::{self, Reader};
use culprit_model::locate_error;

pub(super) fn explain(result: &AnswerCapture<'_>, answer: &ReadableSecondaryRecoveryAnswer) -> Result<Explanation> {
    let (point, reader) = if let Some(reference) = &answer.observation
        && let Some(record) = result.record(reference)?
    {
        let point = record.operational().ok_or_else(|| locate_error!(invalid()))?;
        let window = point
            .body
            .engine_fact()
            .and_then(|fact| fact.recovery_reader(result.projection().source()))
            .ok_or_else(|| locate_error!(invalid()))?;
        (Some(point), Some(Reader { observation: reference, window }))
    } else {
        (None, None)
    };
    let report = crate::analysis::readable_secondary_recovery::explain(answer, point)?;
    secondary_recovery::incident(report, reader)
}
