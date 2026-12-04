use culprit_core::{
    CommitPipelineFact, CommitPipelineOriginal,
    facts::{EngineFact, PostgresFact},
};
use culprit_model::t;

pub(crate) fn commit_fact(
    origin: CommitPipelineOriginal,
    fact: &culprit_core::ObservationBody,
) -> Option<CommitPipelineFact> {
    match fact {
        culprit_core::ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgress(point))) => {
            Some(CommitPipelineFact::Engine {
                original: origin,
                fact: EngineFact::Postgres(PostgresFact::MaintenanceProgress(point.clone())),
            })
        }
        _ => None,
    }
}

pub(crate) fn fact_summary(fact: &EngineFact) -> Option<String> {
    match fact {
        EngineFact::Postgres(PostgresFact::MaintenanceProgress(_)) => {
            Some(t!("view.commit_pipeline.context.maintenance"))
        }
        _ => None,
    }
}
