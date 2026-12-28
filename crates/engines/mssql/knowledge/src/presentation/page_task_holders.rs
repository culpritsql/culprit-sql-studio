//! Native endpoints and the final mapping stay independent; this renderer adds no relationship or verdict.

use super::{PageTaskHolderReport, PageTaskHolderTargetCheck, activity_request, line};
use culprit_check_kit::presentation::{
    statement::sql,
    text,
    work_summary::{SourceQualification, Summary, render_summary},
};
use culprit_model::{format, t};
use culprit_mssql_portable::reports::page_holders::PageTaskHolderExplanation;

pub const MAX_HOLDER_LIMITATIONS: usize = 8;

pub fn page_task_holders(report: &PageTaskHolderReport) -> String {
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &[] as &[String],
        },
        |out| {
            line(out, &t!("evidence.cli.page_holders.original_page", record = report.original_page.place()));
            for entry in report.entries.iter().take(text::BRIEF_FINDING_LIMIT) {
                point(out, entry);
            }
            match &report.final_target {
                Some(target) => final_mapping(out, target),
                None => line(out, &t!("evidence.cli.page_holders.mapping_unavailable")),
            }
            for limitation in report.limitations.iter().take(MAX_HOLDER_LIMITATIONS) {
                line(out, limitation);
            }
        },
    )
}

fn point(out: &mut String, entry: &PageTaskHolderExplanation) {
    line(out, &t!("evidence.cli.page_holders.point", title = &entry.title, at = &entry.observed_at));
    line(out, &entry.explanation);
    match &entry.task {
        Some(task) => line(
            out,
            &t!(
                "evidence.cli.page_holders.task",
                address = format!("{:?}", task.task_address),
                session = native_number(task.session_id),
                request = native_number(task.request_id),
                ecid = format::digits(task.execution_context_id.to_string())
            ),
        ),
        None => line(out, &t!("evidence.cli.page_holders.task_unavailable")),
    }
    match &entry.request {
        Some(request) => line(out, &activity_request(request)),
        None => line(out, &t!("evidence.cli.page_holders.request_unavailable")),
    }
    line(out, &sql(entry.statement.as_ref()));
    line(out, &entry.investigation);
    line(out, &entry.verify);
}

fn final_mapping(out: &mut String, check: &PageTaskHolderTargetCheck) {
    let header = &check.target.header;
    line(
        out,
        &t!(
            "evidence.cli.page_holders.final_mapping",
            at = &check.observed_at,
            database = format::digits(header.database_id.to_string()),
            file = format::digits(header.file_id.to_string()),
            page = format::digits(header.page_id.to_string()),
            object = native_identifier(header.object_id.as_deref()),
            index = native_identifier(header.index_id.as_deref()),
            partition = native_identifier(header.partition_id.as_deref()),
            allocation = native_identifier(header.allocation_unit_id.as_deref())
        ),
    );
}

fn native_number(value: Option<u32>) -> String {
    value.map_or_else(|| t!("evidence.cli.page_holders.not_recorded"), |value| format::digits(value.to_string()))
}

pub fn native_identifier(value: Option<&str>) -> String {
    value.map_or_else(|| t!("evidence.cli.page_holders.not_recorded"), |value| format::digits(value.to_owned()))
}
