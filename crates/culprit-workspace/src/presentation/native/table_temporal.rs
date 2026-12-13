use super::{OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, render_summary, statement};
use culprit_model::t;
use culprit_mssql_portable::reports::catalog::TableTemporalReport;
pub fn table_temporal(report: &TableTemporalReport) -> String {
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        |text| {
            if let (Some(from), Some(until)) = (&report.observed_from, &report.observed_until) {
                text.push('\n');
                text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            let entries = report
                .entries
                .iter()
                .take(crate::presentation::text::BRIEF_FINDING_LIMIT)
                .map(|entry| {
                    let fields = entry
                        .fields
                        .iter()
                        .map(|field| t!("view.counter_ratios.cli.metric", label = &field.label, value = &field.text))
                        .collect::<Vec<_>>()
                        .join(" · ");
                    format!(
                        "{}.{}: {fields} {}",
                        statement::preview(&entry.schema),
                        statement::preview(&entry.table),
                        report.qualification
                    )
                })
                .collect::<Vec<_>>();
            crate::presentation::text::append_brief_details(
                text,
                entries.iter().map(String::as_str),
                OBSERVATION_DETAIL_CHARS,
            );
        },
    )
}
#[cfg(test)]
mod tests;
