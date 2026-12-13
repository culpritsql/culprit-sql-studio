use super::{SourceQualification, Summary, append_remaining_limitations, native_metrics, native_work_summary};
use culprit_core::query_runtime_report::QueryRuntimeFragmentReport;
use culprit_model::{format, t};
pub fn runtime_fragments(report: &QueryRuntimeFragmentReport) -> String {
    let entries = report
        .entries
        .iter()
        .map(|entry| {
            let title = t!("view.runtime_fragments.entry", executions = format::digits(entry.executions.clone()));
            let mut fields = entry
                .metrics
                .iter()
                .flat_map(|metric| {
                    native_metrics(&metric.statistics).map(|value| format!("{}: {}", metric.title, value))
                })
                .collect::<Vec<_>>();
            if let Some(pages) = &entry.page_server_explanation {
                fields.extend(native_metrics(&pages.metrics));
            }
            (title, fields)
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
        entries.iter().map(|(title, fields)| (title.as_str(), fields.clone())),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}
#[cfg(test)]
mod tests;
