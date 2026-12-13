//! The canonical interpreter owns native meanings; the terminal only bounds and escapes derived fields.
use super::{SourceQualification, Summary, append_remaining_limitations, render_summary};
use culprit_model::{coverage::SourceState, t};
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;
const INTERVAL_LIMIT: usize = 3;
const FIELD_LIMIT: usize = 11;
const TEXT_LIMIT: usize = 1024;
fn text(value: &str) -> String {
    culprit_model::format::escaped_preview(value, TEXT_LIMIT).text
}
pub fn managed_instance_resources(report: &ManagedInstanceResourceReport) -> String {
    let title = text(&report.title);
    let summary = text(&report.summary);
    let limitations = report.limitations.iter().take(8).map(|value| text(value)).collect::<Vec<_>>();
    let mut result = render_summary(
        Summary {
            title: &title,
            summary: &summary,
            source: SourceQualification::Single { state: Some(report.source_state), reason: None },
            limitations: &limitations,
        },
        |output| {
            let mut lines = vec![];
            if let (Some(from), Some(until)) = (&report.from, &report.until) {
                lines.push(t!("view.mi_resources.window", from = text(from), until = text(until)));
            }
            if let Some(at) = &report.observed_at {
                lines.push(t!("view.mi_resources.observed", at = text(at)));
            }
            if matches!(report.source_state, SourceState::Collected | SourceState::Partial) {
                for interval in report.intervals.iter().take(INTERVAL_LIMIT) {
                    lines.push(t!(
                        "view.mi_resources.interval",
                        from = text(&interval.started_at),
                        until = text(&interval.ended_at)
                    ));
                    for field in interval.fields.iter().take(FIELD_LIMIT) {
                        lines.push(t!(
                            "evidence.cli.replication_field",
                            label = text(&field.label),
                            value = field
                                .value
                                .as_deref()
                                .or(field.missing_reason.as_deref())
                                .map(text)
                                .unwrap_or_else(|| t!("ui.memory_failures.not_reported"))
                        ));
                    }
                }
            }
            lines.push(text(&report.investigation));
            lines.push(text(&report.verify));
            // The existing summary renderer owns its leading qualification; native fields each have their own cap.
            for line in lines {
                output.push('\n');
                output.push_str(&line);
            }
        },
    );
    append_remaining_limitations(&mut result, &limitations);
    result
}
#[cfg(test)]
mod tests;
