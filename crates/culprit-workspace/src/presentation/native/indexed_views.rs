//! Bounded human/compact output consumes only the canonical indexed-view report.
use super::{SourceQualification, Summary, render_summary, statement::preview};
use crate::reports::mssql::IndexedViewsReport;
use culprit_model::{format, key, t};
use culprit_mssql_portable::reports::catalog::MssqlIndexUsage;
const ENTRY_LIMIT: usize = 3;
pub fn indexed_views(report: &IndexedViewsReport) -> String {
    let mut output = render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source.state),
                reason: report.source.reason_text(),
            },
            limitations: &report.limitations,
        },
        |_| {},
    );
    output.push('\n');
    output.push_str(&report.qualification);
    if let Some(context) = &report.context {
        output.push('\n');
        output.push_str(&t!(
            "view.wait_counters.bounds",
            from = &context.observed_from,
            until = &context.observed_until
        ));
    }
    for entry in report.entries.iter().take(ENTRY_LIMIT) {
        output.push_str("\n\n");
        output.push_str(&t!(
            "view.indexed_views.entry",
            schema = preview(&entry.parent_schema),
            parent = preview(&entry.parent_name),
            index = preview(&entry.index_name),
            native_type = preview(&entry.native_type)
        ));
        output.push('\n');
        output.push_str(&t!(
            "view.indexed_views.index_state",
            unique = if entry.unique { "true" } else { "false" },
            disabled = if entry.disabled { "true" } else { "false" }
        ));
        if let Some(bytes) = &entry.reserved_bytes {
            output.push('\n');
            output.push_str(&t!("view.indexed_views.reserved", bytes = format::digits(bytes.clone())));
        }
        match &entry.usage {
            MssqlIndexUsage::Observed(usage) => {
                output.push('\n');
                output.push_str(&t!(
                    "view.indexed_views.usage",
                    state = if usage.row_present { "present" } else { "absent" }
                ));
                if usage.row_present {
                    for (label, value) in [
                        (key!("view.indexed_views.user_seeks"), &usage.user_seeks),
                        (key!("view.indexed_views.user_scans"), &usage.user_scans),
                        (key!("view.indexed_views.user_lookups"), &usage.user_lookups),
                        (key!("view.indexed_views.user_updates"), &usage.user_updates),
                    ] {
                        output.push('\n');
                        output.push_str(&t!(
                            "view.counter_ratios.cli.metric",
                            label = culprit_model::i18n::t(label, &[]),
                            value = value
                                .as_ref()
                                .map(|value| format::digits(value.clone()))
                                .unwrap_or_else(|| t!("ui.memory_failures.not_reported"))
                        ));
                    }
                }
            }
            MssqlIndexUsage::NotCollected => {
                output.push('\n');
                output.push_str(&t!("view.indexed_views.usage", state = "not-collected"));
            }
            MssqlIndexUsage::NotApplicable => {
                output.push('\n');
                output.push_str(&t!("view.indexed_views.usage", state = "not-applicable"));
            }
        }
        if let Some(configuration) = &entry.configuration {
            super::index_configuration::append_entry(&mut output, configuration);
        }
    }
    if report.entries.len() > ENTRY_LIMIT {
        output.push('\n');
        output.push_str(&t!(
            "view.indexed_views.presentation_limited",
            shown = ENTRY_LIMIT,
            total = report.entries.len()
        ));
    }
    for limitation in report.limitations.iter().skip(1) {
        output.push('\n');
        output.push_str(limitation);
    }
    output
}
#[cfg(test)]
mod tests;
