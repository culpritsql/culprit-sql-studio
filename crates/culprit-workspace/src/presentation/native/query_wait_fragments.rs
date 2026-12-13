//! Concise native fragment output reuses the canonical report and the shared bounded text formatter.
use super::{
    SourceQualification, Summary, append_remaining_limitations, native_metrics, native_work_summary, statement,
};
use culprit_core::query_wait_report::QueryWaitFragmentReport;
use culprit_model::t;
pub fn query_wait_fragments(report: &QueryWaitFragmentReport) -> String {
    let unknown = t!("view.query_wait_fragments.unknown");
    let entries = report
        .entries
        .iter()
        .map(|entry| {
            let label = t!(
                "view.query_wait_fragments.entry",
                category = statement::preview(entry.category_description.as_deref().unwrap_or(&entry.category)),
                outcome = statement::preview(entry.outcome_description.as_deref().unwrap_or(&unknown))
            );
            (label, native_metrics(&entry.metrics).collect::<Vec<_>>())
        })
        .collect::<Vec<_>>();
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source_state),
                reason: report.source_reason.as_deref(),
            },
            limitations: &report.limitations,
        },
        entries.iter().map(|(label, metrics)| (label.as_str(), metrics.clone())),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}
#[cfg(test)]
mod tests;
