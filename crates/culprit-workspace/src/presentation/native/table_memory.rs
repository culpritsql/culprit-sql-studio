//! Human output delegates meaning and bounds to the existing report and shared observation formatter.
use super::{
    SourceQualification, Summary, append_remaining_limitations, native_metrics, native_work_summary, statement,
};
use culprit_core::reports::mssql::TableMemoryReport;
pub fn table_memory(report: &TableMemoryReport) -> String {
    let target = report.original.as_ref().map(|original| {
        format!("{}.{}", statement::preview(&original.metadata.schema), statement::preview(&original.metadata.name))
    });
    let mut text = native_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single {
                state: Some(report.source.state),
                reason: report.source.reason_text(),
            },
            limitations: &report.limitations,
        },
        target.as_deref().into_iter().map(|target| (target, native_metrics(&report.metrics).collect::<Vec<_>>())),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}
#[cfg(test)]
mod tests;
