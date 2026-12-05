//! Native member evidence uses the existing bounded escaped observation formatter.
use super::{SourceQualification, Summary, append_remaining_limitations, native_work_summary, statement};
use culprit_core::{GroupReplicationReport, t};
pub fn group_replication(report: &GroupReplicationReport) -> String {
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.explanation.clone()];
            details.extend(
                entry
                    .groups
                    .iter()
                    .flat_map(|group| &group.fields)
                    .chain(
                        GroupReplicationReport::public_fields(entry)
                            .filter(|field| matches!(field.key.as_str(), "state" | "role" | "version")),
                    )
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
    if let Some(original) = &report.original {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.replication_bounds",
            from = &original.context.observed_from,
            until = &original.context.observed_until
        ));
    }
    append_remaining_limitations(&mut text, &report.limitations);
    text
}
#[cfg(test)]
mod tests;
