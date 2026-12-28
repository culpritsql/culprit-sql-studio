//! Prepare operational records for storage and reconstruct their original read on replay.

#[cfg(engine_answers = "publication")]
use crate::facts::EngineFact;
use crate::{Observation, telemetry::CollectionDescription};
use culprit_model::{EngineId, Result};
#[cfg(engine_answers = "publication")]
use culprit_protocol::required_answers::OwnPublication;
use serde_json::Value;
use std::sync::LazyLock;

struct PublicationEngine {
    engine: EngineId,
    prepare: fn(&Observation, &mut Value) -> Result<()>,
    restore: fn(&CollectionDescription, &str, &mut Value) -> Result<()>,
}

impl PublicationEngine {
    fn of(engine: &EngineId) -> Option<&'static Self> {
        static ENGINES: LazyLock<Vec<PublicationEngine>> =
            LazyLock::new(|| culprit_knowledge_roster::each_engine!(publication, [EngineFact], publication_of).into());
        ENGINES.iter().find(|own| own.engine == *engine)
    }
}

#[cfg(engine_answers = "publication")]
fn publication_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> PublicationEngine
where
    Own: OwnPublication<CollectionDescription>,
{
    PublicationEngine { engine, prepare: Own::prepare_operational, restore: Own::restore_operational }
}

pub(crate) fn prepare(engine: &EngineId, row: &Observation, document: &mut Value) -> Result<()> {
    culprit_model::record_native_lookup();
    match PublicationEngine::of(engine) {
        Some(own) => (own.prepare)(row, document),
        None => Ok(()),
    }
}

pub(crate) fn restore(source: &CollectionDescription, kind: &str, details: &mut Value) -> Result<()> {
    culprit_model::record_native_lookup();
    match PublicationEngine::of(&source.target.engine()) {
        Some(own) => (own.restore)(source, kind, details),
        None => Ok(()),
    }
}
