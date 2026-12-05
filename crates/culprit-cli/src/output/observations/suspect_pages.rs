use super::{SourceQualification, Summary, append_remaining_limitations, render_summary, statement::preview};
#[cfg(test)]
use culprit_core::reports::suspect_pages::public_section;
use culprit_core::{GenericSection, format, t};

pub(crate) fn suspect_pages(report: &GenericSection) -> String {
    let title = report.header.title.to_string();
    let summary = report.body.summary.as_ref().map(ToString::to_string).unwrap_or_default();
    let state = report.header.sources.first().and_then(|source| source.state);
    let reason = report.header.unavailable_reasons.first().map(|reason| reason.message.to_string());
    let limits = report.header.limitations.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut text = render_summary(
        Summary {
            title: &title,
            summary: &summary,
            source: SourceQualification::Single { state, reason: reason.as_deref() },
            limitations: &limits,
        },
        |text| {
            if let (Some(database), Some(id)) = (report.text("database"), report.text("native_database_id")) {
                text.push('\n');
                text.push_str(&t!(
                    "view.performance_counters.database",
                    database = preview(&database.to_string()),
                    id = id
                ));
            }
            if let (Some(from), Some(until)) = (report.text("observed_from"), report.text("observed_until")) {
                text.push('\n');
                text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
            }
            for value in &report.body.values {
                let key = value.key.as_str();
                if !matches!(key, "observed_at" | "active_rows" | "retained_rows" | "last_active_at") {
                    continue;
                }
                if let culprit_core::SectionCell::Text { text: raw } = &value.cell {
                    let display = if matches!(key, "active_rows" | "retained_rows") {
                        format::digits(raw.to_string())
                    } else {
                        raw.to_string()
                    };
                    text.push('\n');
                    text.push_str(&t!("view.counter_ratios.cli.metric", label = &value.label, value = display));
                }
            }
        },
    );
    append_remaining_limitations(&mut text, &limits);
    text
}

#[cfg(test)]
pub(crate) fn compact(report: &GenericSection) -> serde_json::Value {
    serde_json::to_value(public_section(report)).expect("suspect pages section is serializable")
}

#[cfg(test)]
mod tests;
