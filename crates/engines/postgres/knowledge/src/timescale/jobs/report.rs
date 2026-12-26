//! Interpret the retained scheduler population and its catalog coverage before bounding the display.
use super::evidence::{
    SchedulerRow, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleJobPoint, TimescaleJobRunVisibility,
    TimescaleJobViewKind, TimescaleJobsMetadata,
};
use culprit_check_kit::own_schedule::{ReportScope, ScheduleRead, ScheduleReport};
use culprit_model::{
    Error, JobEntryRow, Result,
    dialect::Dialect,
    i18n::{MessageValue, ReportText},
    locate_error, message,
    reports::jobs::{JobEntry, JobEntryKind},
    t,
};
use std::collections::BTreeMap;

pub fn present<Row: SchedulerRow>(
    read: &ScheduleRead<'_, TimescaleJobsMetadata, Row>,
    scope: &ReportScope<'_>,
) -> Result<ScheduleReport> {
    let snapshot = read.snapshot;
    if !read.is_valid() {
        return Err(locate_error!(Error::invalid(t!("view.jobs.invalid"))));
    }
    let mut state_ids = BTreeMap::<&str, usize>::new();
    let mut has_aggregate_configuration = false;
    let mut points = Vec::with_capacity(snapshot.observations.len());
    for row in &snapshot.observations {
        let (source, key, point) =
            row.scheduler_point().ok_or_else(|| locate_error!(Error::invalid(t!("view.jobs.invalid"))))?;
        has_aggregate_configuration |= source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE;
        if let TimescaleJobPoint::State(state) = point {
            *state_ids.entry(&state.job_id).or_default() += 1;
        }
        points.push((point.presentation_priority(), source, key, point));
    }
    points.sort_by_key(|(priority, source, key, _)| (*priority, *source, *key));
    let entries = points
        .into_iter()
        .take(scope.limit)
        .map(|(_, source, key, point)| point.schedule_entry(source, key, &state_ids, scope.dialect))
        .collect::<Result<Vec<_>>>()?;
    let (title, summary) = snapshot.metadata.report_summary(snapshot.observations.len(), has_aggregate_configuration);
    let limitations = snapshot.metadata.report_limitations(
        read.complete,
        snapshot.observations.len() > scope.limit,
        state_ids.values().any(|count| *count > 1),
    );
    Ok(ScheduleReport { title, summary, limitations, entries })
}

impl TimescaleJobPoint<'_> {
    fn schedule_entry(
        self,
        source: &str,
        key: &str,
        states: &BTreeMap<&str, usize>,
        dialect: &dyn Dialect,
    ) -> Result<JobEntry> {
        let entry = |kind, job_id, (section, metrics)| {
            JobEntryRow::from_observation(source, key, job_id, section, metrics).map(|row| JobEntry { kind, row })
        };
        match self {
            Self::State(state) => {
                let duplicate = states.get(state.job_id.as_str()).copied().unwrap_or(0) > 1;
                entry(JobEntryKind::State, Some(state.job_id.clone()), state.section_entry(duplicate))
            }
            Self::Run(run) => entry(JobEntryKind::RetainedRun, Some(run.job_id.clone()), run.section_entry()),
            Self::Aggregate(aggregate) => {
                entry(JobEntryKind::ContinuousAggregate, None, aggregate.section_entry(dialect))
            }
        }
    }
}

impl TimescaleJobsMetadata {
    fn report_limitations(&self, read_complete: bool, entries_limited: bool, duplicate_ids: bool) -> Vec<ReportText> {
        let mut limitations = vec![
            message!("view.jobs.limit.point"),
            message!("view.jobs.limit.history"),
            message!("view.jobs.limit.worker"),
            message!("view.jobs.limit.labels"),
            message!("view.jobs.limit.schedule"),
        ];
        if self.run_visibility != TimescaleJobRunVisibility::DatabaseOwner {
            limitations.push(message!("view.jobs.limit.visibility"));
        }
        if self.successful_runs_logged != Some(true) {
            limitations.push(message!("view.jobs.limit.logging"));
        }
        if self.available(TimescaleJobViewKind::ContinuousAggregates) {
            limitations.push(message!("view.jobs.continuous_aggregates.limit"));
        }
        if !self.available(TimescaleJobViewKind::Statistics) {
            limitations.push(message!("view.jobs.limit.statistics"));
        }
        if !read_complete {
            limitations.push(message!("view.jobs.limit.read"));
        }
        if entries_limited {
            limitations.push(message!("view.jobs.limit.presentation"));
        }
        if duplicate_ids {
            limitations.push(message!("view.jobs.limit.duplicates"));
        }
        limitations.into_iter().map(ReportText::from).collect()
    }
    fn report_summary(&self, row_count: usize, has_aggregate_configuration: bool) -> (ReportText, ReportText) {
        let title = if has_aggregate_configuration { super::AGGREGATE_TITLE } else { super::JOBS_SECTION.title() };
        let summary = if self.extension.is_none() {
            message!("view.jobs.summary.not_installed")
        } else if row_count == 0 {
            message!("view.jobs.summary.empty")
        } else if has_aggregate_configuration {
            message!("view.jobs.continuous_aggregates.summary")
        } else {
            message!("view.jobs.summary.rows", n = row_count, count = MessageValue::Digits(row_count.to_string()))
        };
        (title.display(), summary.into())
    }
}
