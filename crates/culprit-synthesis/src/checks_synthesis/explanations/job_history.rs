//! Job-history projections add evidence from the same verified capture.
use super::*;

pub struct JobHistory<'a> {
    policies: timescale::PolicyCatalog<'a>,
    steps: agent_steps::FailedSteps<'a>,
}
impl<'a> JobHistory<'a> {
    pub fn new(originals: &[&'a dyn OriginalProjection]) -> Self {
        Self { policies: timescale::PolicyCatalog::new(originals), steps: agent_steps::FailedSteps::new(originals) }
    }
    pub fn annotate(&self, original: &dyn OriginalProjection, position: usize, answer: &mut Explanation) -> Result<()> {
        let TelemetryRecord::Operational(row) = &original.records()[position].row().record else { return Ok(()) };
        match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::TimescaleJobRun(_),
            )) => self.policies.annotate_failed_run(original, position, answer),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlAgentHistory(_),
            )) => self.steps.annotate(original, position, answer),
            _ => Ok(()),
        }
    }
}
