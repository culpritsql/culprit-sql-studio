//! Select an incident or a positive recovery point from the same native scheduler capture.
use super::*;
use culprit_protocol::scheduler::SchedulerOriginal;

pub struct TimescaleOriginal<'a> {
    metadata: &'a TimescaleJobsMetadata,
    coverage: &'a [StateSourceCoverage],
    observed_from: &'a str,
    observed_until: &'a str,
}

pub enum SchedulerIncident<'a> {
    MaterializationLate { point: &'a TimescaleContinuousAggregate, max_lag_minutes: u32 },
    JobFailed { run: &'a TimescaleJobRun, extension: String, finished_at: &'a str },
}

impl TimescaleJobsMetadata {
    pub fn original<'a>(&'a self, source: SchedulerOriginal<'a>) -> Option<TimescaleOriginal<'a>> {
        (source.source == TIMESCALE_JOBS_SOURCE
            && source.target.engine() == ID
            && source.target.database().is_some()
            && source.partition.is_valid_for(source.target)
            && *source.partition == SourcePartition::Target
            && self.matches_population(source.observed_from, source.records, source.coverage))
        .then_some(TimescaleOriginal {
            metadata: self,
            coverage: source.coverage,
            observed_from: source.observed_from,
            observed_until: source.observed_until,
        })
    }
}

impl TimescaleOriginal<'_> {
    pub(crate) fn collected(&self, source: &str) -> bool {
        self.coverage
            .iter()
            .any(|row| row.source == source && row.complete_scope && row.state == SourceState::Collected)
    }

    pub(crate) fn accepted<'row>(&self, row: &'row impl SchedulerRow) -> Option<TimescaleJobPoint<'row>> {
        let (source, key, point) = row.scheduler_point()?;
        if !self.metadata.accepts(self.observed_from, self.observed_until, source, point) {
            return None;
        }
        let expected = match point {
            TimescaleJobPoint::State(state) => state.key(),
            TimescaleJobPoint::Run(run) => run.key(),
            TimescaleJobPoint::Aggregate(aggregate) => aggregate.key(),
        };
        (expected.ok()? == key).then_some(point)
    }

    pub fn incident<'row>(&self, row: &'row impl SchedulerRow) -> Option<SchedulerIncident<'row>> {
        match self.accepted(row)? {
            TimescaleJobPoint::Aggregate(point) if point.behind_objective()? => {
                Some(SchedulerIncident::MaterializationLate {
                    point,
                    max_lag_minutes: point.objective()?.max_lag_minutes,
                })
            }
            TimescaleJobPoint::Run(run) if run.succeeded == Some(false) => {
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
        let TimescaleJobPoint::Aggregate(point) = self.accepted(row)? else { return None };
        point.objective().is_some().then_some(point)
    }

    pub fn observes_healthy(&self, row: &impl SchedulerRow) -> bool {
        self.freshness(row).and_then(|point| point.behind_objective()) == Some(false)
    }
}
