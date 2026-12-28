//! Render the shared writer report without acquiring SQL or revising its original native relationships.

use super::{MappedPageTarget, PageWaitWriterExplanation, PageWaitWriterReport, line};
use culprit_check_kit::presentation::{
    request_labels::{self, optional as label},
    statement, text,
    work_summary::{SourceQualification, Summary, render_summary},
};
use culprit_model::{format, t};

pub const MAX_WRITER_LIMITATIONS: usize = 8;

pub fn page_wait_writers(report: &PageWaitWriterReport) -> String {
    let reason = report.source_reason.as_deref().map(statement::preview);
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: reason.as_deref() },
            limitations: &[] as &[String],
        },
        |out| {
            line(out, &t!("evidence.cli.page_holders.original_page", record = report.original_page.place()));
            original_target(out, &report.original_target);
            line(
                out,
                &t!(
                    "evidence.cli.page_writers.counts",
                    shown = format::digits(report.entries.len().min(text::BRIEF_FINDING_LIMIT).to_string()),
                    total = format::digits(report.entries.len().to_string())
                ),
            );
            for entry in report.entries.iter().take(text::BRIEF_FINDING_LIMIT) {
                candidate(out, entry);
            }
            for limitation in report.limitations.iter().take(MAX_WRITER_LIMITATIONS) {
                line(out, limitation);
            }
        },
    )
}

pub fn original_target(out: &mut String, target: &MappedPageTarget) {
    let object = target.object.as_ref();
    line(
        out,
        &t!(
            "evidence.cli.page_writers.original_target",
            schema = label(object.map(|object| object.schema.as_str())),
            object = label(object.map(|object| object.name.as_str())),
            index = label(object.and_then(|object| object.index_name.as_deref())),
            database = format::digits(target.header.database_id.to_string()),
            file = format::digits(target.header.file_id.to_string()),
            page = format::digits(target.header.page_id.to_string())
        ),
    );
}

fn candidate(out: &mut String, entry: &PageWaitWriterExplanation) {
    line(
        out,
        &t!(
            "evidence.cli.observation_entry",
            title = statement::preview(&entry.title),
            explanation = &entry.explanation
        ),
    );
    line(out, &statement::sql(entry.sql.as_ref()));
    line(out, &request_labels::client(entry.client.as_ref()));
    line(out, &entry.investigation);
    line(out, &entry.verify);
}
