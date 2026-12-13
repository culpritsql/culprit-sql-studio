//! Bounded, escaped text from a member report's owner-selected public fields.
use super::{SourceQualification, Summary, append_remaining_limitations, native_work_summary, statement};
use culprit_check_kit::replication::{MemberReportSurface, MemberReportView};
use culprit_model::t;

pub fn member_replication(report: MemberReportView<'_>) -> String {
    let mut text = native_work_summary(
        Summary {
            title: report.title,
            summary: report.summary,
            source: SourceQualification::Multiple(report.sources),
            limitations: report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
            details.extend(
                entry
                    .groups
                    .iter()
                    .flat_map(|group| report.group_fields(group))
                    .chain(report.fields(entry, MemberReportSurface::Text))
                    .map(|field| {
                        t!(
                            "evidence.cli.replication_field",
                            label = &field.label,
                            value = field
                                .value
                                .as_deref()
                                .map(statement::preview)
                                .unwrap_or_else(|| t!("evidence.cli.replication_unknown"))
                        )
                    }),
            );
            details.push(entry.investigation.clone());
            details.push(entry.verify.clone());
            (entry.title.as_str(), details)
        }),
    );
    if let Some((from, until)) = report.original_read_bounds {
        text.push('\n');
        text.push_str(&t!("evidence.cli.replication_bounds", from = from, until = until));
    }
    append_remaining_limitations(&mut text, report.limitations);
    text
}

#[cfg(test)]
#[path = "galera/tests.rs"]
mod galera_tests;
#[cfg(test)]
#[path = "group_replication/tests.rs"]
mod group_replication_tests;
