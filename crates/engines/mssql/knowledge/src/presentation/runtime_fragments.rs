//! Concise runtime fragment output reuses the canonical report and the shared bounded text formatter.

use culprit_check_kit::presentation::work_summary::{
    SourceQualification, Summary, append_remaining_limitations, metric_lines, native_work_summary,
};
use culprit_model::{format, t};
use culprit_mssql_portable::reports::fragments::QueryRuntimeFragmentReport;

pub fn runtime_fragments<Ref, Read>(report: &QueryRuntimeFragmentReport<Ref, Read>) -> String {
    let entries = report
        .entries
        .iter()
        .map(|entry| {
            let title = t!("view.runtime_fragments.entry", executions = format::digits(entry.executions.clone()));
            let mut fields = entry
                .metrics
                .iter()
                .flat_map(|metric| metric_lines(&metric.statistics).map(|value| format!("{}: {}", metric.title, value)))
                .collect::<Vec<_>>();
            if let Some(pages) = &entry.page_server_explanation {
                fields.extend(metric_lines(&pages.metrics));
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
