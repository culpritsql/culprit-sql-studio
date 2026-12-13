//! Presentation of the same typed temporary work used by the registered diagnosis.

use crate::TemporaryWorkExplanation;
use culprit_checks::temporary_work_evidence::{self, Measurement};
use culprit_model::{Metric, format, t, workload::StatementTemporaryWork};

pub fn explain(work: &StatementTemporaryWork) -> Option<TemporaryWorkExplanation> {
    let evidence = temporary_work_evidence::evidence(work)?;
    let (title, summary, limitations) = temporary_work_evidence::words(&evidence);
    let metrics = temporary_work_evidence::measurements(&evidence)
        .into_iter()
        .map(|(key, value)| match value {
            Measurement::Count(count) => Metric::said_text(key, format::digits(count.get().to_string())),
            Measurement::Number(value, unit) => Metric::said(key, value, unit),
        })
        .collect();
    Some(TemporaryWorkExplanation {
        title,
        summary,
        metrics,
        limitations,
        investigation: t!("view.temporary_work.investigation"),
        verify: t!("view.temporary_work.verify"),
    })
}

#[cfg(test)]
mod tests;
