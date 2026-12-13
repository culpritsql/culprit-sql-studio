#[cfg(test)]
export_bindings!(MssqlAgentJobsSnapshot,);

use super::{agent_metadata_matches_source, invalid};
use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_model::StateSourceCoverage;
use culprit_model::error::Result;
use culprit_mssql::agent_jobs::MssqlAgentJobsMetadata;
use culprit_mssql::agent_jobs::{AgentRows, AgentSampleRef};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod declared;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(fixed = culprit_mssql_portable::ID)]
pub struct MssqlAgentJobsSnapshot {
    pub context: NativeReadContext,
    pub metadata: MssqlAgentJobsMetadata,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<crate::Observation>,
}
impl MssqlAgentJobsSnapshot {
    pub fn from_source(source: &CollectionDescription, observations: Vec<crate::Observation>) -> Result<Self> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata })),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !agent_metadata_matches_source(metadata, source, snapshot) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let value = Self {
            context: source.snapshot_read_context()?,
            metadata: metadata.as_ref().clone(),
            sources: snapshot.sources.clone(),
            observations,
        };
        value.is_valid_read(false).then_some(value).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        let Some(records) = self.sources.iter().try_fold(0u32, |sum, source| sum.checked_add(source.records)) else {
            return false;
        };
        let samples = self.observations.iter().map(|row| {
            if !row.is_valid() {
                return None;
            }
            Some(AgentSampleRef { source: &row.source, key: &row.key, row: row.body.mssql_agent_row()? })
        });
        AgentRows::from_original(&self.context, &self.metadata, records, &self.sources, read_complete, samples).is_ok()
    }
}
