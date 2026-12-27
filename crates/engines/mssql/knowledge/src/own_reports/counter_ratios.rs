//! Ratios of two performance counters, such as the share of pages that were found in memory: from a scan, from one saved
//! capture, and as text and JSON.
use super::{MssqlReport, explained, performance_counters};
use crate::{
    facts::{scan::OwnScan, snapshot::FactIn},
    read_sources::resources::PERFORMANCE_COUNTERS,
    resources::performance::ratios::{MAX_COUNTER_RATIO_ENTRIES, explain, explain_captured},
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        statement::preview,
        text::BRIEF_FINDING_LIMIT,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, render_summary},
    },
};
use culprit_model::{Result, disclosure::SqlDisclosure, message, plan::digest, t};
use culprit_mssql_portable::reports::performance::CounterRatioReport;
use culprit_protocol::{own_rows::HostRow, saved_report::OwnRead};
use serde_json::{Value, json};

/// The report of the server's counters shows the ratios too. They stand on their own only if it doesn't.
pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let shown = performance_counters::of_the_server(context, scan);
    if shown.is_ok_and(|counters| counters.is_some_and(|counters| counters.ratios.is_some())) {
        return Explained::from(None);
    }
    let mut samples = scan.counters().iter().filter(|sample| !sample.ratios.is_empty()).peekable();
    let report = samples.peek().is_some().then(|| explain(samples, context.source(PERFORMANCE_COUNTERS.id), true));
    let invalid = message!("view.counter_ratios.invalid");
    let report = report.and_then(|report| explained(PERFORMANCE_COUNTERS.id, invalid, report));
    Explained::from(report).map(|report| MssqlReport::CounterRatios(Box::new(report)))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::CounterRatios(Box::new(explain_captured(read)?)))
}

pub(super) fn text(report: &CounterRatioReport) -> String {
    let mut text = render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        |text| {
            for entry in report.entries.iter().take(BRIEF_FINDING_LIMIT) {
                text.push_str("\n\n");
                text.push_str(&entry.title);
                text.push('\n');
                text.push_str(&entry.explanation);
                if let Some(object) = &entry.native_object {
                    text.push('\n');
                    text.push_str(&t!(
                        "view.counter_ratios.cli.population",
                        object = preview(object),
                        instance = entry
                            .native_instance
                            .as_deref()
                            .map(preview)
                            .unwrap_or_else(|| t!("view.counter_ratios.uninstanced"))
                    ));
                }
                for metric in &entry.metrics {
                    text.push('\n');
                    text.push_str(&t!(
                        "view.counter_ratios.cli.metric",
                        label = &metric.label,
                        value = metric.text.as_deref().unwrap_or("")
                    ));
                }
                if let Some(at) = &entry.observed_at {
                    text.push('\n');
                    text.push_str(&t!("view.counter_ratios.cli.clock", at = at));
                }
            }
            if report.entries.len() > BRIEF_FINDING_LIMIT {
                text.push('\n');
                text.push_str(&t!("view.counter_ratios.limit.presentation"));
            }
        },
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

pub(super) fn shown(report: &CounterRatioReport, _: SqlDisclosure) -> Value {
    value(report)
}

/// A compact view keeps native counts but never exposes the raw source body or physical cache labels.
pub(super) fn value(ratios: &CounterRatioReport) -> Value {
    json!({
        "title":ratios.title,"summary":ratios.summary,"source_state":ratios.source_state,
        "read_complete":ratios.read_complete,"declared_ratios":ratios.declared_ratios,
        "presented_ratios":ratios.entries.len().min(MAX_COUNTER_RATIO_ENTRIES),"entries_limited":ratios.entries_limited || ratios.entries.len()>MAX_COUNTER_RATIO_ENTRIES,
        "entries":ratios.entries.iter().take(MAX_COUNTER_RATIO_ENTRIES).map(|entry|json!({
            "reference":digest(entry.observation_key.as_bytes()),"kind":entry.kind,"scope":entry.scope,
            "observed_at":entry.observed_at,"title":entry.title,"explanation":entry.explanation,
            "issues":entry.issues,"metrics":entry.metrics,
        })).collect::<Vec<_>>(),"limitations":ratios.limitations,
    })
}

#[cfg(test)]
mod tests;
