//! Attach the owner's event catalog presentation to the common jobs report.
use super::{
    JobEntry, JobEntryKind, JobExecutionProjection, JobsReport, MAX_JOB_EXECUTION_ENTRIES, MysqlEventsSnapshot, Result,
    outcome,
};
use culprit_protocol::CollectionBudget;

pub(crate) fn explain(
    read: &MysqlEventsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
    access: culprit_model::engine_access::EngineAccess,
    roster: &culprit_model::Roster,
) -> Result<JobsReport> {
    let typed = culprit_mysql_knowledge::jobs::declared_event_read(read, read_complete)?;
    access.require_owner(read.context.target.engine())?;
    let limit = max_entries.min(MAX_JOB_EXECUTION_ENTRIES);
    let presentation =
        culprit_mysql_knowledge::jobs::present(&typed, roster, &CollectionBudget::upper_limits(), limit)?;
    let row_count = typed.rows.len();
    let coverage = &read.sources[0];
    Ok(JobsReport {
        context: read.context.clone(),
        sources: vec![outcome(coverage, row_count, read_complete)?],
        read_complete,
        native_rows: coverage.records,
        observed_rows: row_count as u32,
        entries_limited: row_count > limit,
        title: presentation.title,
        summary: presentation.summary,
        limitations: presentation.limitations,
        entries: presentation.rows.into_iter().map(|row| JobEntry { kind: JobEntryKind::State, row }).collect(),
        executions,
    })
}

#[cfg(test)]
mod tests;
