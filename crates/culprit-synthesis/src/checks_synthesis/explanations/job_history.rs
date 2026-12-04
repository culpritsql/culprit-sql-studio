//! Job-history projections add evidence from the same verified capture.
use super::*;
use culprit_core::evidence::NativeProjection;

pub struct JobHistory<'a> {
    policies: timescale::PolicyCatalog<'a>,
    steps: agent_steps::FailedSteps<'a>,
}
impl<'a> JobHistory<'a> {
    pub fn new(originals: &[&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        Self { policies: timescale::PolicyCatalog::new(originals), steps: agent_steps::FailedSteps::new(originals) }
    }
    pub fn annotate(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        answer: &mut Explanation,
    ) -> Result<()> {
        let TelemetryRecord::Operational(row) = &original.records()[position].row().record else { return Ok(()) };
        match row.body.engine_fact() {
            Some(culprit_core::facts::EngineFact::Postgres(_)) => {
                self.policies.annotate_failed_run(original, position, answer)
            }
            Some(culprit_core::facts::EngineFact::Mssql(_)) => self.steps.annotate(original, position, answer),
            _ => Ok(()),
        }
    }
}
