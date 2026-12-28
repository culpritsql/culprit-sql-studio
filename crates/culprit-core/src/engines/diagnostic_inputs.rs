//! Original evidence and retained diagnostic scopes qualified by their owning engine.

#[cfg(engine_answers = "diagnostic_inputs")]
use crate::facts::EngineFact;
use culprit_model::EngineId;
#[cfg(engine_answers = "diagnostic_inputs")]
use culprit_protocol::OwnDiagnosticInputs;
use culprit_protocol::{CollectionTarget, DiagnosticInputIneligibility, QueryIdGeneration, SourcePartition};
use std::sync::LazyLock;

type QualifyHistory =
    fn(&str, &CollectionTarget, &SourcePartition, &QueryIdGeneration) -> Result<(), DiagnosticInputIneligibility>;
type QualifyFailures = fn(&CollectionTarget, &SourcePartition, &str) -> Result<(), DiagnosticInputIneligibility>;

struct DiagnosticInputsEngine {
    engine: EngineId,
    query_history_namespace: QualifyHistory,
    database_failure_events: QualifyFailures,
}

impl DiagnosticInputsEngine {
    fn of(engine: &EngineId) -> Option<&'static Self> {
        static ENGINES: LazyLock<Vec<DiagnosticInputsEngine>> =
            LazyLock::new(|| culprit_knowledge_roster::each_engine!(diagnostic_inputs, [EngineFact], inputs_of).into());
        ENGINES.iter().find(|own| own.engine == *engine)
    }
}

#[cfg(engine_answers = "diagnostic_inputs")]
fn inputs_of<Own: OwnDiagnosticInputs>(engine: EngineId, _: fn(Own) -> EngineFact) -> DiagnosticInputsEngine {
    DiagnosticInputsEngine {
        engine,
        query_history_namespace: Own::query_history_namespace,
        database_failure_events: Own::database_failure_events,
    }
}

/// Whether the hours of this query history belong to one database, so that an incident can go on from one to the next.
pub(crate) fn query_history_namespace(
    name: &str,
    target: &CollectionTarget,
    partition: &SourcePartition,
    query_ids: &QueryIdGeneration,
) -> Result<(), DiagnosticInputIneligibility> {
    match DiagnosticInputsEngine::of(&target.engine()) {
        Some(own) => (own.query_history_namespace)(name, target, partition, query_ids),
        None => Err(DiagnosticInputIneligibility::UnsupportedSource),
    }
}

pub(crate) fn database_failure_events(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> Result<(), DiagnosticInputIneligibility> {
    match DiagnosticInputsEngine::of(&target.engine()) {
        Some(own) => (own.database_failure_events)(target, partition, source),
        None => Err(DiagnosticInputIneligibility::SharedOwnershipUnavailable),
    }
}
