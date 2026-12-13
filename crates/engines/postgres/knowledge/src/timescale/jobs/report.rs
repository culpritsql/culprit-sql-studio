//! Interpret the retained scheduler population and its catalog coverage before bounding the display.
use super::evidence::{
    SchedulerRow, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleJobPoint, TimescaleJobRunVisibility,
    TimescaleJobViewKind, TimescaleJobsMetadata, TimescaleJobsSnapshot,
};
use culprit_model::{
    Error, JobEntryRow, Result, SourceOutcome,
    dialect::Dialect,
    i18n::{MessageValue, ReportText},
    locate_error, message, t,
};
use std::collections::BTreeMap;

pub enum ScheduleEntry {
    State(JobEntryRow),
    Run(JobEntryRow),
    Aggregate(JobEntryRow),
}

pub struct SchedulePresentation {
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub sources: Vec<SourceOutcome>,
    pub entries: Vec<ScheduleEntry>,
}

impl<Row: SchedulerRow> TimescaleJobsSnapshot<Row> {
    pub fn present(
        &self,
        read_complete: bool,
        max_entries: usize,
        dialect: &dyn Dialect,
    ) -> Result<SchedulePresentation> {
        if !self.is_valid_read(read_complete) {
            return Err(locate_error!(Error::invalid(t!("view.jobs.invalid"))));
        }
        let mut state_ids = BTreeMap::<&str, usize>::new();
        let mut counts = BTreeMap::<&str, usize>::new();
        let mut points = Vec::with_capacity(self.observations.len());
        for row in &self.observations {
            let (source, key, point) =
                row.scheduler_point().ok_or_else(|| locate_error!(Error::invalid(t!("view.jobs.invalid"))))?;
            *counts.entry(source).or_default() += 1;
            if let TimescaleJobPoint::State(state) = point {
                *state_ids.entry(&state.job_id).or_default() += 1;
            }
            points.push((point.presentation_priority(), source, key, point));
        }
        points.sort_by_key(|(priority, source, key, _)| (*priority, *source, *key));
        let entries = points
            .into_iter()
            .take(max_entries)
            .map(|(_, source, key, point)| point.schedule_entry(source, key, &state_ids, dialect))
            .collect::<Result<Vec<_>>>()?;
        let sources = self
            .sources
            .iter()
            .map(|source| {
                let rows = counts.get(source.source.as_str()).copied().unwrap_or(0);
                culprit_check_kit::sections::job_source_outcome(source, rows, read_complete)
            })
            .collect::<Result<Vec<_>>>()?;
        let (title, summary) = self
            .metadata
            .report_summary(self.observations.len(), counts.contains_key(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE));
        let limitations = self.metadata.report_limitations(
            read_complete,
            self.observations.len() > max_entries,
            state_ids.values().any(|count| *count > 1),
        );
        Ok(SchedulePresentation { title, summary, limitations, sources, entries })
    }
}

impl TimescaleJobPoint<'_> {
    fn schedule_entry(
        self,
        source: &str,
        key: &str,
        states: &BTreeMap<&str, usize>,
        dialect: &dyn Dialect,
    ) -> Result<ScheduleEntry> {
        let row = |job_id, (section, metrics)| JobEntryRow::from_observation(source, key, job_id, section, metrics);
        match self {
            Self::State(state) => {
                let duplicate = states.get(state.job_id.as_str()).copied().unwrap_or(0) > 1;
                Ok(ScheduleEntry::State(row(Some(state.job_id.clone()), state.section_entry(duplicate))?))
            }
            Self::Run(run) => Ok(ScheduleEntry::Run(row(Some(run.job_id.clone()), run.section_entry())?)),
            Self::Aggregate(aggregate) => Ok(ScheduleEntry::Aggregate(row(None, aggregate.section_entry(dialect))?)),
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
        let title = if has_aggregate_configuration {
            message!("view.jobs.continuous_aggregates.report_title")
        } else {
            message!("view.jobs.title")
        };
        let summary = if self.extension.is_none() {
            message!("view.jobs.summary.not_installed")
        } else if row_count == 0 {
            message!("view.jobs.summary.empty")
        } else if has_aggregate_configuration {
            message!("view.jobs.continuous_aggregates.summary")
        } else {
            message!("view.jobs.summary.rows", n = row_count, count = MessageValue::Digits(row_count.to_string()))
        };
        (title.into(), summary.into())
    }
}
