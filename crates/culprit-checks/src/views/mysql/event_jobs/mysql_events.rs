//! Configured events and native last starts remain independent from execution outcomes.
use super::*;
use culprit_model::locate_error;
pub(crate) fn explain(
    read: &MysqlEventsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
    access: culprit_core::EngineAccess,
) -> Result<JobsReport> {
    let typed = read.declared_read(read_complete)?;
    access.require_owner(read.context.target.engine())?;
    // The existing Jobs entry supplies one admitted owner handle. Its profile is the only one this view may use.
    let roster = culprit_core::Roster::new([access.profile()], &[]).map_err(|_| locate_error!(invalid()))?;
    let limit = max_entries.min(MAX_JOB_EXECUTION_ENTRIES);
    let entries = culprit_mysql_knowledge::jobs::project(&typed, &roster, &CollectionBudget::upper_limits(), limit)?
        .into_iter()
        .map(entry)
        .collect();
    let row_count = typed.rows.len();
    let coverage = &read.sources[0];
    let mut limitations = vec![
        t!("view.mysql_events.limit.outcome"),
        t!("view.mysql_events.limit.scope"),
        t!("view.mysql_events.limit.clock"),
        t!("view.mysql_events.limit.setting"),
    ];
    match read.sources[0].error_code {
        Some(culprit_core::ErrorCode::PermissionDenied) => limitations.push(t!("view.mysql_events.limit.denied")),
        Some(culprit_core::ErrorCode::Unsupported) => limitations.push(t!("view.mysql_events.limit.unsupported")),
        Some(_) => limitations.push(t!("view.mysql_events.limit.failed")),
        None => {}
    }
    if !read.metadata.database_event_visibility {
        limitations.push(t!("view.mysql_events.limit.visibility"));
    }
    if !read_complete {
        limitations.push(t!("view.jobs.limit.read"));
    }
    if read.sources.iter().any(|source| source.state == SourceState::Partial) {
        limitations.push(t!("view.mysql_events.limit.partial"));
    }
    if row_count > limit {
        limitations.push(t!("view.jobs.limit.presentation"));
    }
    Ok(JobsReport {
        context: read.context.clone(),
        sources: vec![outcome(coverage, row_count, read_complete)],
        read_complete,
        native_rows: coverage.records,
        observed_rows: row_count as u32,
        entries_limited: row_count > limit,
        title: t!("view.mysql_events.title"),
        summary: t!(
            "view.mysql_events.summary",
            setting = setting(read.metadata.scheduler_setting),
            at = &read.metadata.scheduler_observed_at,
            zone = read.metadata.session_time_zone.as_deref().unwrap_or(&t!("view.mysql_events.unknown"))
        ),
        limitations,
        entries,
        executions,
    })
}
fn setting(setting: Option<MysqlEventSchedulerSetting>) -> String {
    match setting {
        Some(MysqlEventSchedulerSetting::On) => "ON".into(),
        Some(MysqlEventSchedulerSetting::Off) => "OFF".into(),
        Some(MysqlEventSchedulerSetting::Disabled) => "DISABLED".into(),
        _ => t!("view.mysql_events.unknown"),
    }
}
fn entry(row: culprit_model::sections::JobEntryRow) -> JobEntry {
    JobEntry {
        source: row.source.into_string(),
        observation_key: row.observation_key,
        job_id: row.job_id,
        kind: JobEntryKind::State,
        title: row.entry.title.text().to_owned(),
        explanation: row.entry.explanation.text().to_owned(),
        metrics: row.metrics,
        investigation: row.entry.investigation.first().map_or_else(String::new, |text| text.text().to_owned()),
        verify: row.entry.verification.first().map_or_else(String::new, |text| text.text().to_owned()),
    }
}
fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}
#[cfg(test)]
mod tests;
