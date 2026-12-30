//! Select an incident or a positive recovery point from the same native scheduler capture.
use super::*;
use culprit_model::UtcInstant;
use culprit_protocol::{
    diagnostic_revision::{GoodRun, Moment, WorkRow},
    scheduler::SchedulerOriginal,
};

pub struct TimescaleOriginal<'a> {
    metadata: &'a TimescaleJobsMetadata,
    coverage: &'a [StateSourceCoverage],
    observed_from: &'a str,
    observed_until: &'a str,
}

pub enum SchedulerIncident<'a> {
    MaterializationLate { point: &'a TimescaleContinuousAggregate, max_lag_minutes: u32 },
    JobFailed(FailedJobRun<'a>),
}

/// A run that failed, as its own row says it. If the server shows no runs, the list of the jobs still says when the last one
/// of each job failed.
pub struct FailedJobRun<'a> {
    pub job: &'a str,
    pub started_at: &'a str,
    pub finished_at: &'a str,
    pub sql_state: Option<&'a str>,
    pub native_run_id: Option<&'a str>,
    pub procedure: Option<&'a TimescaleReportedJobProcedure>,
    pub extension: String,
}

impl TimescaleJobsMetadata {
    pub fn original<'a>(&'a self, source: SchedulerOriginal<'a>) -> Option<TimescaleOriginal<'a>> {
        (source.source == TIMESCALE_JOBS_SOURCE
            && source.target.engine() == ID
            && source.target.database().is_some()
            && source.partition.is_valid_for(source.target)
            && names_its_server(source.partition)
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
                Some(SchedulerIncident::JobFailed(FailedJobRun {
                    job: &run.job_id,
                    started_at: &run.started_at,
                    finished_at,
                    sql_state: run.sql_state.as_deref(),
                    native_run_id: run.native_run_id.as_deref(),
                    procedure: run.procedure.as_ref(),
                    extension: self.metadata.extension.as_ref()?.key().ok()?,
                }))
            }
            TimescaleJobPoint::State(state) if !self.shows_runs_of(state) => {
                self.last_failure(state).map(SchedulerIncident::JobFailed)
            }
            _ => None,
        }
    }

    /// One failure must not open an incident from both lists.
    fn shows_runs_of(&self, state: &TimescaleJobState) -> bool {
        let was_read = |row: &StateSourceCoverage| {
            row.source == TIMESCALE_JOB_RUNS_SOURCE && row.state != SourceState::Unavailable
        };
        self.metadata.shows_runs_of(state) && self.coverage.iter().any(was_read)
    }

    /// The server keeps the last run of a job for as long as the job exists. Only as old a run counts as in the list of runs.
    fn last_failure<'row>(&self, state: &'row TimescaleJobState) -> Option<FailedJobRun<'row>> {
        let statistics = state.statistics.as_ref()?;
        let (
            Some(TimescaleJobLastRun::Failed),
            Some(TimescaleJobTimestamp::Finite { at: started_at }),
            Some(TimescaleJobTimestamp::Finite { at: finished_at }),
        ) = (&statistics.last_run_status, &statistics.last_run_started_at, &statistics.last_run_finished_at)
        else {
            return None;
        };
        ObservationBounds::new(started_at, finished_at)?;
        ObservationBounds::new(finished_at, &state.observed_at)?;
        Some(FailedJobRun {
            job: &state.job_id,
            started_at,
            finished_at,
            sql_state: None,
            native_run_id: None,
            procedure: None,
            extension: self.metadata.extension.as_ref()?.key().ok()?,
        })
        .filter(|run| self.metadata.run_window.contains(run.started_at))
    }

    /// The list has every job, and its statistics say when the job went well the last time. The history of the runs has only
    /// the failed ones, unless somebody switches the others on. The first text is the job and the second one the
    /// installation of the extension, as in the incident of a failure.
    pub fn work(&self, row: &impl SchedulerRow) -> Option<(Vec<String>, WorkRow)> {
        let (job, says) = match self.accepted(row)? {
            TimescaleJobPoint::State(state) => {
                (&state.job_id, WorkRow { is_listed: true, went_well: self.last(state) })
            }
            TimescaleJobPoint::Run(run) if run.completed_successfully() == Some(true) => {
                let went_well = Some(GoodRun::Listed(moment(run.finished_at.as_deref()?)?));
                (&run.job_id, WorkRow { is_listed: false, went_well })
            }
            TimescaleJobPoint::Run(_) | TimescaleJobPoint::Aggregate(_) => return None,
        };
        Some((vec![job.clone(), self.metadata.extension.as_ref()?.key().ok()?], says))
    }

    fn last(&self, state: &TimescaleJobState) -> Option<GoodRun> {
        let all_listed = self.metadata.successful_runs_logged == Some(true);
        match state.statistics.as_ref().and_then(|known| known.last_successful_finish.as_ref()) {
            Some(TimescaleJobTimestamp::Finite { at }) => Some(GoodRun::Last { at: moment(at)?, all_listed }),
            Some(TimescaleJobTimestamp::NegativeInfinity) => Some(GoodRun::Never),
            Some(TimescaleJobTimestamp::PositiveInfinity) | None => (!all_listed).then_some(GoodRun::Unlisted),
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

fn moment(at: &str) -> Option<Moment> {
    UtcInstant::parse(at).ok().map(|at| Moment::at(&at))
}
