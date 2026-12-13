//! Native replication observations retain direction, identity and unknown values before any UI projection.
#[cfg(test)]
export_bindings!(ReplicationFact, ReplicationObservation,);

use super::{CollectionDescription, Deserialize, Result, Serialize, TS};
use crate::telemetry::valid_key;
use culprit_model::native_counters::NativeCounterSet;

pub use culprit_mssql::replication::samples::{
    AvailabilityGroupContext, AvailabilityReplicaContext, AvailabilityReplicaSample, GeoReplicationSample,
};
use culprit_mssql::replication::samples::{Sample, is_topology_source};

use culprit_model::replication::NativeReplicationSample;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum ReplicationFact {
    Native(Box<NativeReplicationSample>),
    Engine(crate::facts::EngineFact),
}
impl ReplicationFact {
    pub(crate) fn owner_sample(&self) -> Option<Sample<'_>> {
        let Self::Engine(fact) = self else { return None };
        fact.replication_sample()
    }

    pub fn key(&self) -> String {
        match self {
            Self::Native(row) => row.key.clone(),
            Self::Engine(_) => self.owner_sample().map(Sample::key).unwrap_or_default(),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Native(row) => row.is_valid(),
            Self::Engine(_) => self.owner_sample().is_some_and(Sample::is_valid),
        }
    }
}

pub(in crate::telemetry) use culprit_model::identity::native_guid;

/// Attach the native channel's measured counters to the common retained record tag.
pub fn mysql_channel_observation(measurements: NativeCounterSet) -> Result<ReplicationObservation> {
    let source = culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE.into();
    let fact = ReplicationFact::Native(Box::new(NativeReplicationSample::new(measurements)?));
    Ok(ReplicationObservation { source, fact })
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct ReplicationObservation {
    pub source: String,
    pub fact: ReplicationFact,
}
impl ReplicationObservation {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.source)
            && self.fact.is_valid()
            && self
                .fact
                .owner_sample()
                .and_then(Sample::topology_source)
                .map_or_else(|| !is_topology_source(&self.source), |source| source == self.source)
    }
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() {
            return false;
        }
        let Some(sample) = self.fact.owner_sample().filter(|sample| sample.topology_source().is_some()) else {
            return true;
        };
        let Ok(Some(scope)) = source.replication_topology_scope() else { return false };
        source.snapshot_read_context().is_ok_and(|context| sample.matches_topology_read(scope, &context))
    }
}
