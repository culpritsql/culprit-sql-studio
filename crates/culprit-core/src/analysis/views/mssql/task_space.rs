//! Bind task-space observations to the owner's pure interpreter.
use crate::{
    SourceOutcome, TaskSpaceReport,
    telemetry::{ActivityClient, ActivityObservation, TaskSpaceObservation},
};
use culprit_model::Result;
use culprit_mssql::request_work::task_space::report as owner;

impl owner::TaskSpaceRequest for ActivityObservation {
    fn has_session_generation_authority(&self) -> bool {
        self.has_session_generation_authority_for_profile(crate::engines::native_policy::mssql())
    }

    fn client(&self) -> Option<&ActivityClient> {
        self.client.as_ref()
    }
}

pub fn explain(
    observations: &[&TaskSpaceObservation],
    source: Option<&SourceOutcome>,
    engine: crate::EngineAccess,
) -> Result<TaskSpaceReport> {
    owner::explain(observations, source, engine.grammar())
}

#[cfg(test)]
mod tests;
