//! Job-history projections add evidence from the same verified capture.
use super::{Explanation, OriginalProjection, Result, TelemetryRecord, agent_steps, timescale};
use crate::evidence::NativeProjection;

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
        let Some(fact) = row.body.engine_fact() else { return Ok(()) };
        fact.annotate_retained_job(
            answer,
            |answer| self.policies.annotate_failed_run(original, position, answer),
            |answer| self.steps.annotate(original, position, answer),
        )
    }
}
