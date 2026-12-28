//! Whether a capture has every row that a follow-up read of its engine promised.
#[cfg(engine_answers = "investigations")]
use crate::facts::EngineFact;
use crate::{Observation, telemetry::CollectionDescription};
#[cfg(engine_answers = "investigations")]
use culprit_model::EngineId;
#[cfg(engine_answers = "investigations")]
use culprit_protocol::own_promised_rows::OwnPromises;
use culprit_protocol::own_promised_rows::PromisedRows;

/// Every engine counts its own rows in each capture.
pub(crate) struct Promises(Vec<Box<dyn PromisedRows<CollectionDescription>>>);

impl Default for Promises {
    fn default() -> Self {
        Self(culprit_knowledge_roster::each_engine!(investigations, [EngineFact], promised_by).into())
    }
}

impl Promises {
    pub(crate) fn record(&mut self, row: &Observation) {
        self.0.iter_mut().for_each(|own| own.record(row));
    }

    pub(crate) fn are_complete(&self, source: &CollectionDescription) -> bool {
        self.0.iter().all(|own| own.are_complete(source))
    }
}

#[cfg(engine_answers = "investigations")]
fn promised_by<Own: OwnPromises<CollectionDescription>>(
    _: EngineId,
    _: fn(Own) -> EngineFact,
) -> Box<dyn PromisedRows<CollectionDescription>> {
    Own::promised_rows()
}
