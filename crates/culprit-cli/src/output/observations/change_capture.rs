//! One bounded presentation policy for native CDC and change-feed original reports.
use super::{SourceQualification, Summary, append_remaining_limitations, native_work_summary, statement};
use culprit_core::{reports::change_capture_report::ChangeCaptureHistory, t};
const DISPLAY_FIELDS: usize = 5;
pub(super) fn render(history: ChangeCaptureHistory<'_>) -> String {
    let mut text = native_work_summary(
        Summary {
            title: history.title,
            summary: history.summary,
            source: SourceQualification::Single { state: Some(history.source_state), reason: None },
            limitations: history.limitations,
        },
        history.entries(culprit_workspace::presentation::text::BRIEF_FINDING_LIMIT, DISPLAY_FIELDS).map(|entry| {
            let mut details = vec![entry.explanation.to_owned()];
            details.extend(entry.fields.iter().map(|field| {
                t!(
                    "view.counter_ratios.cli.metric",
                    label = &field.label,
                    value = field
                        .value
                        .as_deref()
                        .map(statement::preview)
                        .unwrap_or_else(|| t!("view.wait_counters.unknown"))
                )
            }));
            details.extend([entry.investigation.to_owned(), entry.verify.to_owned()]);
            (entry.title, details)
        }),
    );
    if let Some(bounds) = &history.original_read_bounds {
        text.push('\n');
        text.push_str(&t!("view.wait_counters.bounds", from = bounds.from, until = bounds.until));
    }
    append_remaining_limitations(&mut text, history.limitations);
    text
}

#[cfg(test)]
pub(crate) fn compact(history: ChangeCaptureHistory<'_>) -> serde_json::Value {
    let displayed = history
        .entries(culprit_workspace::presentation::text::BRIEF_FINDING_LIMIT, DISPLAY_FIELDS)
        .map(|entry| {
            serde_json::json!({
                "title":entry.title,"explanation":entry.explanation,"observed_at":entry.observed_at,
                "fields":entry.fields,"investigation":entry.investigation,"verify":entry.verify
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({"title":history.title,"summary":history.summary,"source_state":history.source_state,"sources":history.sources,
        "read_complete":history.read_complete,"limitations":history.limitations,
        "entries_available":history.entries_available(),"entries_presented":displayed.len(),"entries":displayed,
        "original_read_bounds":history.original_read_bounds})
}
