//! One brief human report: what it says, how its sources ended, its first entries and its first limitation.
use super::text;
use culprit_model::{Metric, SourceOutcome, SourceState, format, t};

pub const OBSERVATION_DETAIL_CHARS: usize = 1024;

pub struct Summary<'a, Text> {
    pub title: &'a str,
    pub summary: &'a str,
    pub source: SourceQualification<'a>,
    pub limitations: &'a [Text],
}

pub enum SourceQualification<'a> {
    Single { state: Option<SourceState>, reason: Option<&'a str> },
    Multiple(&'a [SourceOutcome]),
}

pub fn native_work_summary<'a>(
    summary: Summary<'a, impl AsRef<str>>,
    entries: impl Iterator<Item = (&'a str, Vec<String>)>,
) -> String {
    render_summary(summary, |text| append_native_work_entries(text, entries))
}

/// The same for a list of any length, with how many entries there are if the text leaves some out.
pub fn counted_work_summary<'a>(
    summary: Summary<'a, impl AsRef<str>>,
    entries: impl ExactSizeIterator<Item = (&'a str, Vec<String>)>,
) -> String {
    let available = entries.len();
    render_summary(summary, |text| {
        append_native_work_entries(text, entries);
        append_entries_shown(text, text::BRIEF_FINDING_LIMIT, available);
    })
}

/// Say how many entries there are if a brief text has room for only the first of them.
pub fn append_entries_shown(text: &mut String, room: usize, available: usize) {
    if available > room {
        let (shown, available) = (format::digits(room.to_string()), format::digits(available.to_string()));
        text.push('\n');
        text.push_str(&t!("evidence.cli.entries_shown", shown = shown, available = available));
    }
}

/// Every measured value with its label. One without a value has nothing to say here.
pub fn metric_lines(metrics: &[Metric]) -> impl Iterator<Item = String> + '_ {
    metrics.iter().filter_map(|metric| {
        let value = metric.text.as_ref()?;
        Some(format!("{}: {}", metric.label, format::escaped_preview(value, OBSERVATION_DETAIL_CHARS).text))
    })
}

pub fn append_native_work_entries<'a>(text: &mut String, entries: impl Iterator<Item = (&'a str, Vec<String>)>) {
    // Bound observations and each field independently; an earlier timing field must not hide later memory,
    // statement-binding or verification evidence in the same structured observation.
    let details = entries.map(|(title, fields)| {
        let fields = fields.iter().map(|field| text::brief_detail(field, OBSERVATION_DETAIL_CHARS)).collect::<Vec<_>>();
        t!(
            "evidence.cli.observation_entry",
            title = text::brief_detail(title, OBSERVATION_DETAIL_CHARS),
            explanation = fields.join("\n")
        )
    });
    text::append_brief_items(text, details)
}

pub fn render_summary(report: Summary<'_, impl AsRef<str>>, append_entries: impl FnOnce(&mut String)) -> String {
    let mut text = format!("{}\n{}", report.title, report.summary);
    match report.source {
        SourceQualification::Single { state, reason } => append_single_source(&mut text, state, reason),
        SourceQualification::Multiple(sources) => append_native_sources(&mut text, sources),
    }
    append_entries(&mut text);
    // Pure views put their general observation qualification first; words never drive a decision here.
    if let Some(limitation) = report.limitations.first() {
        text.push('\n');
        text.push_str(limitation.as_ref());
    }
    text
}

/// Everything after the first one, which `render_summary` has already written.
pub fn append_remaining_limitations(text: &mut String, limitations: &[impl AsRef<str>]) {
    // Native report qualifications are finite and apply to every row. A finding-count limit must not hide a gap.
    for limitation in limitations.iter().skip(1) {
        text::append_brief_details(text, std::iter::once(limitation.as_ref()), OBSERVATION_DETAIL_CHARS);
    }
}

pub fn append_single_source(text: &mut String, state: Option<SourceState>, reason: Option<&str>) {
    let qualification = match state {
        Some(SourceState::Collected | SourceState::Empty) => None,
        Some(SourceState::Partial) => Some(t!("evidence.cli.source_partial")),
        Some(SourceState::Unavailable | SourceState::NotApplicable) => Some(t!("evidence.cli.source_unavailable")),
        None => Some(t!("evidence.cli.source_unknown")),
    };
    for line in qualification.iter().map(String::as_str).chain(reason) {
        text.push('\n');
        text.push_str(line);
    }
}

pub fn append_native_sources(text: &mut String, sources: &[SourceOutcome]) {
    if sources.is_empty() {
        append_single_source(text, None, None);
    }
    for source in sources {
        let message = match source.state {
            SourceState::Collected => culprit_model::key!("evidence.cli.native_source.collected"),
            SourceState::Empty => culprit_model::key!("evidence.cli.native_source.empty"),
            SourceState::Partial => culprit_model::key!("evidence.cli.native_source.partial"),
            SourceState::Unavailable => culprit_model::key!("evidence.cli.native_source.unavailable"),
            SourceState::NotApplicable => culprit_model::key!("evidence.cli.native_source.not_applicable"),
        };
        text.push('\n');
        text.push_str(&culprit_model::i18n::t(message, &[("source", source.source.as_str().into())]));
        if let Some(reason) = &source.reason {
            text.push('\n');
            text.push_str(reason.text());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_list_says_how_many_entries_it_has_and_a_short_one_does_not() {
        let report = |entries: usize| {
            let summary = Summary {
                title: "title",
                summary: "summary",
                source: SourceQualification::Single { state: Some(SourceState::Collected), reason: None },
                limitations: &["limitation"],
            };
            counted_work_summary(summary, (0..entries).map(|_| ("entry", vec!["field".into()])))
        };
        let said = t!("evidence.cli.entries_shown", shown = "3", available = "4");
        assert!(!report(3).contains("available"));
        assert!(report(4).ends_with(&format!("field\n{said}\nlimitation")));
    }

    #[test]
    fn a_long_field_is_cut_and_the_next_one_stays() {
        let text = |length: usize| {
            let mut text = String::new();
            let fields = vec!["x".repeat(length), "memory".into()];
            append_native_work_entries(&mut text, [("title", fields)].into_iter());
            text
        };
        let whole = "x".repeat(1_024);
        assert!(text(1_024).ends_with(&format!("{whole}\nmemory")));
        assert!(text(1_025).ends_with(&format!("{whole}…\nmemory")));
    }
}
