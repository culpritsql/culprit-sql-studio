//! Native replication observations retain direction, identity and unknown values before any UI projection.
#[cfg(test)]
export_bindings!(ReplicationFact, ReplicationObservation,);

use super::{CollectionDescription, Deserialize, Result, Serialize, TS};
use crate::telemetry::valid_key;
use culprit_model::native_counters::NativeCounterSet;

use culprit_model::EngineId;
use culprit_mssql::replication::samples::Sample;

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

/// Attach the native channel's measured counters to the common retained record tag.
pub fn mysql_channel_observation(measurements: NativeCounterSet) -> Result<ReplicationObservation> {
    let source = culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE.into();
    let fact = ReplicationFact::Native(Box::new(NativeReplicationSample::new(measurements)?));
    Ok(ReplicationObservation { source, fact })
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(validate = Self::validate_owner)]
pub struct ReplicationObservation {
    pub source: String,
    pub fact: ReplicationFact,
}
impl ReplicationObservation {
    pub(crate) fn native_sample(
        &self,
    ) -> Option<(culprit_check_kit::replication::NativeSample<'_>, &NativeReplicationSample)> {
        let ReplicationFact::Native(sample) = &self.fact else { return None };
        let native =
            culprit_check_kit::replication::NativeSample { source: &self.source, measurements: &sample.measurements };
        Some((native, sample))
    }

    fn validate_owner(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        if let Some(owner) = <dyn crate::NativeReplication>::view_owner(&self.source)? {
            visitor.claim(&owner)?;
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        let Ok(owner) = <dyn crate::NativeReplication>::view_owner(&self.source) else { return false };
        valid_key(&self.source)
            && self.fact.is_valid()
            && match self.fact.owner_sample() {
                Some(sample) => {
                    sample.accepts_source(&self.source)
                        && owner
                            .is_none_or(|engine| culprit_protocol::require_capture_owner(&self.fact, &engine).is_ok())
                }
                None => !<dyn crate::NativeReplication>::requires_native_fact(&self.source),
            }
    }

    pub(super) fn topology_sample(&self) -> Option<Sample<'_>> {
        self.fact.owner_sample().filter(|sample| sample.requires_topology())
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() || culprit_protocol::require_capture_owner(self, &source.target.engine()).is_err() {
            return false;
        }
        let Some(sample) = self.topology_sample() else {
            return true;
        };
        let Ok(Some(scope)) = source.replication_topology_scope() else { return false };
        source.snapshot_read_context().is_ok_and(|context| sample.matches_topology_read(scope, &context))
    }
}
