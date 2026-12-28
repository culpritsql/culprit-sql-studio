//! SQL Server CLI text and wire presentation over admitted report models.

pub mod cache_entry_memory;
pub mod completed_spills;
pub mod page_server_reads;
pub mod page_task_holders;
pub mod page_waits;
pub mod page_writers;
pub mod query_wait_fragments;
pub mod runtime_fragments;

pub use crate::plan_cache::runtime::spills_report::{
    CompletedSpillEntry, CompletedSpillReference, CompletedSpillReport,
};
pub use crate::query_store::compilation::report::{CompilationExplanation, CompilationReport};
pub use crate::query_store::statement_report::QueryStoreStatementExplanation;
pub use crate::request_work::page_waits::report::{
    PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest, PageWaitReport,
    holders::PageTaskHolderReport,
    writers::{PageWaitWriterExplanation, PageWaitWriterReport},
};
pub use culprit_mssql_portable::reports::{
    cache_memory::CacheEntryMemoryReport,
    page_reads::{PAGE_SERVER_READS_SOURCE, PageServerReadExplanation},
    statements::StatementGrantReport,
};

pub type PageTaskHolderTargetCheck =
    culprit_mssql_portable::reports::page_waits::PageTaskHolderTargetCheck<culprit_protocol::NativeReadContext>;
pub type MappedPageTarget =
    culprit_mssql_portable::reports::page_waits::MappedPageTarget<culprit_protocol::NativeReadContext>;

pub use cache_entry_memory::cache_entry_memory;
pub use completed_spills::{completed_spills, completed_spills_invalid_reason};
pub use page_server_reads::page_server_reads;
pub use page_task_holders::page_task_holders;
pub use page_waits::page_waits;
pub use page_writers::page_wait_writers;
pub use query_wait_fragments::query_wait_fragments;
pub use runtime_fragments::runtime_fragments;

use culprit_check_kit::presentation::{
    text,
    work_summary::{
        OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, append_remaining_limitations, metric_lines,
        native_work_summary, render_summary,
    },
};
use culprit_model::{ActivityKey, format, t};

pub fn append_query_history_window(text: &mut String, window: Option<(&str, &str)>, collected: Option<(&str, &str)>) {
    if let Some((from, until)) = window {
        text.push('\n');
        text.push_str(&t!("view.query_wait_fragments.window", from = from, until = until));
    }
    if let Some((from, until)) = collected {
        text.push('\n');
        text.push_str(&t!("ui.memory_failures.read_between", from = from, until = until));
    }
}

pub fn statement_grants(report: &StatementGrantReport) -> String {
    let title = report.title.render();
    let summary = report.summary.render();
    let limitations = report.limitations.iter().map(|message| message.render()).collect::<Vec<_>>();
    let entries = report
        .entries
        .iter()
        .take(text::BRIEF_FINDING_LIMIT)
        .map(|entry| {
            t!(
                "evidence.cli.statement_grant_entry",
                title = entry.title.render(),
                explanation = entry.explanation.render()
            )
        })
        .collect::<Vec<_>>();
    render_summary(
        Summary {
            title: &title,
            summary: &summary,
            source: SourceQualification::Multiple(&report.sources),
            limitations: &limitations,
        },
        |out| text::append_brief_details(out, entries.iter().map(String::as_str), OBSERVATION_DETAIL_CHARS),
    )
}

pub fn compilation(report: &CompilationReport) -> String {
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            let mut details = vec![entry.explanation.to_string()];
            details.extend(metric_lines(&entry.metrics));
            if let Some(statement) = &entry.statement {
                details.push(statement.explanation.to_string());
                if let Some(sql) = &statement.preview {
                    details.push(t!("evidence.cli.compilation.statement", sql = sql));
                }
                if statement.unavailable.is_some() {
                    details.push(t!("evidence.cli.compilation.statement_unavailable"));
                }
            }
            details.extend([entry.investigation.to_string(), entry.verify.to_string()]);
            (entry.title.as_str(), details)
        }),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    if let Some(definitions) = &report.definition_read {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.compilation.definition_counts",
            selected = format::digits(definitions.selected_rows.to_string()),
            observed = format::digits(definitions.observed_rows.to_string())
        ));
    }
    if let Some(comparison) = &report.comparison {
        text.push('\n');
        let summary = match (&comparison.observed_from, &comparison.observed_until) {
            (Some(from), Some(until)) => format!(
                "{}\n{}",
                comparison.summary,
                t!("view.compilation.comparison.bounds", from = from, until = until)
            ),
            _ => comparison.summary.clone(),
        };
        let entries = comparison.entries.iter().map(|entry| {
            (
                entry.identity.query_id.as_str(),
                vec![entry.explanation.clone(), entry.investigation.clone(), entry.verify.clone()],
            )
        });
        text.push_str(&native_work_summary(
            Summary {
                title: &comparison.title,
                summary: &summary,
                source: SourceQualification::Single { state: report.source_state, reason: None },
                limitations: &comparison.limitations,
            },
            entries,
        ));
        for limitation in comparison.limitations.iter().skip(1) {
            text.push('\n');
            text.push_str(limitation);
        }
    }
    text
}

pub(crate) fn line(text: &mut String, value: &str) {
    text.push('\n');
    text.extend(value.chars().take(OBSERVATION_DETAIL_CHARS));
    if value.chars().count() > OBSERVATION_DETAIL_CHARS {
        text.push('…');
    }
}

pub(crate) fn activity_request(key: &ActivityKey) -> String {
    let session = t!(
        "evidence.cli.blocking_session",
        id = format!("{:?}", key.session.id),
        generation = format!("{:?}", key.session.generation)
    );
    match &key.request {
        Some(request) => t!(
            "evidence.cli.blocking_request",
            session = session,
            id = format!("{:?}", request.id),
            generation = format!("{:?}", request.generation)
        ),
        None => session,
    }
}
