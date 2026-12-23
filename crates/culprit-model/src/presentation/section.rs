//! Present public sections after their producer has applied field and source policy.

use crate::{
    GenericSection, JobEntryRow, JobState, JobsSection, Metric, SectionCell, SectionEntry, SectionValue, SourceState,
    Unit, format, t,
};

const FIELD_CHARS: usize = 1024;

/// Both portable section kinds share a frame. Native payloads are dispatched by the report's host.
#[derive(Clone, Copy)]
pub enum Section<'a> {
    Generic(&'a GenericSection),
    Jobs(&'a JobsSection<JobEntryRow>),
}

impl Section<'_> {
    pub fn text(self) -> String {
        let header = match self {
            Self::Generic(section) => &section.header,
            Self::Jobs(section) => &section.header,
        };
        let mut lines = vec![escaped(header.title.text())];
        if let Self::Generic(section) = self
            && let Some(summary) = &section.body.summary
        {
            lines.push(escaped(summary.text()));
        }
        for source in &header.sources {
            let name = source.source.as_str();
            let state = match source.state {
                Some(SourceState::Collected) => t!("evidence.cli.native_source.collected", source = name),
                Some(SourceState::Empty) => t!("evidence.cli.native_source.empty", source = name),
                Some(SourceState::Partial) => t!("evidence.cli.native_source.partial", source = name),
                Some(SourceState::Unavailable) => t!("evidence.cli.native_source.unavailable", source = name),
                Some(SourceState::NotApplicable) => t!("evidence.cli.native_source.not_applicable", source = name),
                None => line(name, &t!("evidence.cli.source_unknown")),
            };
            lines.push(state);
        }
        for reason in &header.unavailable_reasons {
            lines.push(line(reason.source.as_str(), reason.message.text()));
        }
        if let Some(count) = header.observed_rows {
            lines.push(line(&t!("ui.replication.observed_rows"), &format::digits(count.to_string())));
        }
        match self {
            Self::Generic(section) => {
                let body = &section.body;
                lines.extend(body.values.iter().map(value_line));
                for entry in &body.entries {
                    append_entry(&mut lines, entry);
                }
                for table in &body.tables {
                    let labels = table.columns.iter().map(|column| escaped(column.label.text())).collect::<Vec<_>>();
                    lines.push(labels.join(" | "));
                    for row in &table.rows {
                        let values = table
                            .columns
                            .iter()
                            .map(|column| row.get(&column.key).map_or_else(unknown, SectionCell::shown))
                            .collect::<Vec<_>>();
                        lines.push(values.join(" | "));
                    }
                }
                lines.extend(body.prose.iter().map(|text| escaped(text.text())));
            }
            Self::Jobs(section) => {
                for row in &section.rows {
                    append_entry(&mut lines, &row.entry);
                    if let Some(state) = row.state {
                        let status = match state {
                            JobState::Running => "progress",
                            JobState::Succeeded => "succeeded",
                            JobState::Failed => "failed",
                            JobState::Cancelled => "cancelled",
                            JobState::Skipped => "skipped",
                        };
                        lines.push(t!("ui.jobs.execution.status", status = status));
                    }
                    if let Some(at) = &row.occurred_at {
                        lines.push(line(&t!("view.jobs.metric.started_at"), at.as_str()));
                    }
                    lines.extend(row.metrics.iter().map(metric_line));
                }
            }
        }
        lines.extend(header.limitations.iter().map(|text| escaped(text.text())));
        lines.join("\n")
    }

    pub fn markdown(self) -> String {
        markdown_text_block(&self.text())
    }
}

impl SectionCell {
    /// The value as every front door writes it.
    pub fn shown(&self) -> String {
        match self {
            Self::Missing => unknown(),
            Self::Text { text } => escaped(text.text()),
            Self::Number { value, unit } => number(*value, *unit),
            Self::Counter { value } => format::digits(value.get().to_string()),
            Self::Code { code } => code.get().to_string(),
            Self::Time { at } => escaped(at.as_str()),
            Self::LocalTime { at } => escaped(at),
            Self::Private { value, .. } => escaped(value),
        }
    }
}

/// JSON carries the exact typed values and clocks. It never includes the database address from the receipt.
pub fn public_generic(section: &GenericSection) -> GenericSection {
    let mut section = section.clone();
    section.header.withhold_database_identity();
    section
}

pub fn public_jobs(section: &JobsSection<JobEntryRow>) -> JobsSection<JobEntryRow> {
    let mut section = section.clone();
    section.header.withhold_database_identity();
    section
}

/// Keep native text literal even when it contains backticks, links, or HTML.
pub fn markdown_text_block(text: &str) -> String {
    const MINIMUM_FENCE_WIDTH: usize = 3;
    let longest = text.split(|character| character != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(MINIMUM_FENCE_WIDTH.max(longest + 1));
    format!("{fence}text\n{text}\n{fence}\n")
}

fn append_entry(lines: &mut Vec<String>, entry: &SectionEntry) {
    lines.push(t!(
        "evidence.cli.observation_entry",
        title = escaped(entry.title.text()),
        explanation = escaped(entry.explanation.text())
    ));
    lines.extend(entry.values.iter().map(value_line));
    lines.extend(entry.investigation.iter().chain(&entry.verification).map(|text| escaped(text.text())));
}

fn value_line(value: &SectionValue) -> String {
    t!("view.counter_ratios.cli.metric", label = escaped(value.label.text()), value = value.cell.shown())
}

fn metric_line(metric: &Metric) -> String {
    let value = metric.text.as_deref().map_or_else(|| number(metric.value, metric.unit), escaped);
    t!("view.counter_ratios.cli.metric", label = escaped(&metric.label), value = value)
}

fn number(value: f64, unit: Unit) -> String {
    match unit {
        Unit::Ms => format::duration(value),
        Unit::Bytes => format::bytes(value),
        Unit::Ratio => format::percent(value),
        Unit::Days => format::days(value),
        Unit::Count | Unit::Rows | Unit::Pages => format::count(value),
        Unit::Text => unknown(),
    }
}

fn unknown() -> String {
    t!("ui.common.unknown")
}

fn line(label: &str, value: &str) -> String {
    t!("view.counter_ratios.cli.metric", label = escaped(label), value = escaped(value))
}

fn escaped(value: &str) -> String {
    let mut rendered = String::new();
    for (index, character) in value.chars().enumerate() {
        if index == FIELD_CHARS {
            rendered.push('…');
            break;
        }
        // Keep printable punctuation literal. The enclosing Markdown fence handles its syntax.
        match character {
            '"' | '\\' | '\'' => rendered.push(character),
            other => rendered.extend(other.escape_debug()),
        }
    }
    rendered
}
