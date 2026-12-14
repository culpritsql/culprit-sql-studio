use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MysqlFact},
    telemetry::{CollectionDescription, SourceObservation},
};
use culprit_mysql_knowledge::session_memory::SessionMemorySnapshot;

impl CollectionDescription {
    pub(in crate::telemetry) fn session_memory_verdict(&self, row: &Observation) -> Option<bool> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &self.observation else {
            return None;
        };
        let allocation = match &row.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::SessionMemory(point))) => Some(point.as_ref()),
            _ => None,
        };
        SessionMemorySnapshot::row_verdict(&self.target, snapshot, allocation)
    }
}

#[cfg(test)]
mod tests;
