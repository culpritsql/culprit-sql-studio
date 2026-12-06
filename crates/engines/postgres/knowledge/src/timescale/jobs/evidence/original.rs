//! Select an incident or a positive recovery point from the same native scheduler capture.
use super::*;
use culprit_protocol::CollectionTarget;

pub struct TimescaleOriginal<'a> {
    metadata: &'a TimescaleJobsMetadata,
    observed_from: &'a str,
    observed_until: &'a str,
}

pub struct TimescaleOriginalSource<'a> {
    pub source: &'a str,
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub observed_from: &'a str,
    pub observed_until: &'a str,
    pub records: u32,
    pub coverage: &'a [StateSourceCoverage],
}

pub enum SchedulerIncident<'a> {
    MaterializationLate { point: &'a TimescaleContinuousAggregate, max_lag_minutes: u32 },
    JobFailed { run: &'a TimescaleJobRun, extension: String, finished_at: &'a str },
}

impl TimescaleJobsMetadata {
    pub fn original<'a>(&'a self, source: TimescaleOriginalSource<'a>) -> Option<TimescaleOriginal<'a>> {
        (source.source == TIMESCALE_JOBS_SOURCE
            && source.target.engine() == ID
            && source.target.database().is_some()
            && source.partition.is_valid_for(source.target)
            && *source.partition == SourcePartition::Target
            && self.matches_population(source.observed_from, source.records, source.coverage))
        .then_some(TimescaleOriginal {
            metadata: self,
            observed_from: source.observed_from,
            observed_until: source.observed_until,
        })
    }
}

impl TimescaleOriginal<'_> {
    fn accepted<'row>(&self, row: &'row impl SchedulerRow) -> Option<(&'row str, TimescaleJobPoint<'row>)> {
        let (source, key, point) = row.scheduler_point()?;
        self.metadata.accepts(self.observed_from, self.observed_until, source, point).then_some((key, point))
    }

    pub fn incident<'row>(&self, row: &'row impl SchedulerRow) -> Option<SchedulerIncident<'row>> {
        let (key, point) = self.accepted(row)?;
        match point {
            TimescaleJobPoint::Aggregate(point) if point.key().ok()? == key && point.behind_objective()? => {
                Some(SchedulerIncident::MaterializationLate {
                    point,
                    max_lag_minutes: point.objective()?.max_lag_minutes,
                })
            }
            TimescaleJobPoint::Run(run) if run.key().ok()? == key && run.succeeded == Some(false) => {
                let finished_at = run.finished_at.as_deref()?;
                ObservationBounds::new(finished_at, &run.observed_at)?;
                Some(SchedulerIncident::JobFailed {
                    run,
                    extension: self.metadata.extension.as_ref()?.key().ok()?,
                    finished_at,
                })
            }
            _ => None,
        }
    }

    pub fn freshness<'row>(&self, row: &'row impl SchedulerRow) -> Option<&'row TimescaleContinuousAggregate> {
        let (key, TimescaleJobPoint::Aggregate(point)) = self.accepted(row)? else { return None };
        (point.key().ok()? == key && point.objective().is_some()).then_some(point)
    }
}
