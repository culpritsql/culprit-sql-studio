//! Job-history projections add evidence from the same verified capture.
use super::*;

pub(super) struct JobHistory<'a> {
    policies: timescale::PolicyCatalog<'a>,
    steps: agent_steps::FailedSteps<'a>,
}
impl<'a> JobHistory<'a> {
    pub(super) fn new(originals: &[&'a dyn OriginalProjection]) -> Self {
        Self { policies: timescale::PolicyCatalog::new(originals), steps: agent_steps::FailedSteps::new(originals) }
    }
    pub(super) fn annotate(
        &self,
        original: &dyn OriginalProjection,
        position: usize,
        answer: &mut Explanation,
    ) -> Result<()> {
        let TelemetryRecord::Operational(row) = &original.records()[position].row().record else { return Ok(()) };
        match &row.fact {
            OperationalFact::TimescaleJobRun(_) => self.policies.annotate_failed_run(original, position, answer),
            OperationalFact::MssqlAgentHistory(_) => self.steps.annotate(original, position, answer),
            _ => Ok(()),
        }
    }
}
