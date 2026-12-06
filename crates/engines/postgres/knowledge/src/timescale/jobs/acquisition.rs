//! Unbound rows from a single scheduler read. Every observed key is computed from its original point.
use super::evidence::*;
use culprit_model::{Coverage, Result, SourceState, message};
use culprit_protocol::{CollectionStop, SourceShutdown};

pub type JobRead = TimescaleJobsSnapshot<JobRow>;
#[derive(Clone, Debug)]
pub enum JobValue {
    State(Box<TimescaleJobState>),
    Run(Box<TimescaleJobRun>),
    Aggregate(Box<TimescaleContinuousAggregate>),
}
#[derive(Clone, Debug)]
pub struct JobRow {
    key: String,
    value: JobValue,
}
impl JobRow {
    pub fn new(value: JobValue) -> Result<Self> {
        let key = match &value {
            JobValue::State(point) => point.key()?,
            JobValue::Run(point) => point.key()?,
            JobValue::Aggregate(point) => point.key()?,
        };
        Ok(Self { key, value })
    }
    pub fn forget_materialization(&mut self) -> Result<()> {
        if let JobValue::Aggregate(point) = &mut self.value {
            point.materialization = None;
            self.key = point.key()?;
        }
        Ok(())
    }
    pub fn into_parts(self) -> (String, JobValue) {
        (self.key, self.value)
    }
}
impl SchedulerRow for JobRow {
    fn scheduler_point(&self) -> Option<(&str, &str, TimescaleJobPoint<'_>)> {
        let (source, point) = match &self.value {
            JobValue::State(point) => (TIMESCALE_JOBS_SOURCE, TimescaleJobPoint::State(point)),
            JobValue::Run(point) => (TIMESCALE_JOB_RUNS_SOURCE, TimescaleJobPoint::Run(point)),
            JobValue::Aggregate(point) => (TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleJobPoint::Aggregate(point)),
        };
        Some((source, &self.key, point))
    }
}
/// Scan coverage includes the original acquisition error, the host's byte admission and the final close outcome.
pub struct SettledJobs {
    pub original: Result<JobRead>,
    pub shutdown: SourceShutdown,
    pub byte_limit: usize,
}
impl SettledJobs {
    pub fn bind<T>(self, bind: impl FnOnce(JobRead, usize) -> Result<T>) -> (Option<T>, Coverage) {
        let mut coverage = Coverage::default();
        let result = self.original.and_then(|read| {
            let sources = read.sources.clone();
            Ok((bind(read, self.byte_limit)?, sources))
        });
        let owners = [&super::JOBS, &super::JOB_RUNS, &super::CONTINUOUS_AGGREGATES];
        let capture = match result {
            Ok((bound, states)) if self.shutdown == SourceShutdown::Quiescent => {
                for (source, state) in owners.into_iter().zip(states) {
                    if matches!(state.state, SourceState::Collected | SourceState::Empty) {
                        coverage.recorded(source, state.state, None);
                    } else {
                        coverage.recorded_message(source, state.state, message!("provider.postgres.jobs.coverage"));
                    }
                }
                Some(bound)
            }
            Ok(_) => None,
            Err(error) => {
                for source in owners {
                    coverage.source_failed(source, &error);
                }
                None
            }
        };
        if self.shutdown == SourceShutdown::Unconfirmed {
            for source in owners {
                coverage.source_failed(source, &CollectionStop::CancellationUnconfirmed.error());
            }
        }
        (capture, coverage)
    }
}
