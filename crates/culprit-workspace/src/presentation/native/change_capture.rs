//! One bounded presentation policy for native CDC and change-feed original reports.
use super::{SourceQualification, Summary, append_remaining_limitations, native_work_summary, statement};
use crate::presentation::change_capture::ChangeCaptureHistory;
use culprit_model::t;
const DISPLAY_FIELDS: usize = 5;
pub(super) fn render(history: ChangeCaptureHistory<'_>) -> String {
    let mut text = native_work_summary(
        Summary {
            title: history.title,
            summary: history.summary,
            source: SourceQualification::Single { state: Some(history.source_state), reason: None },
            limitations: history.limitations,
        },
        history.entries(crate::presentation::text::BRIEF_FINDING_LIMIT, DISPLAY_FIELDS).map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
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
            details.extend([entry.investigation.to_string(), entry.verify.to_string()]);
            (entry.title.as_str(), details)
        }),
    );
    if let Some(bounds) = &history.original_read_bounds {
        text.push('\n');
        text.push_str(&t!("view.wait_counters.bounds", from = bounds.from, until = bounds.until));
    }
    append_remaining_limitations(&mut text, history.limitations);
    text
}
