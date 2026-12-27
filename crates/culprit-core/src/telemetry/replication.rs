//! Native replication observations retain direction, identity and unknown values before any UI projection.
#[cfg(test)]
export_bindings!(ReplicationFact, ReplicationObservation,);

use super::{CollectionDescription, Deserialize, Serialize, TS};
use crate::engines::replication;
use crate::facts::EngineFact;
use crate::telemetry::valid_key;

use culprit_check_kit::own_replication::ReplicationRow;
use culprit_model::EngineId;
use culprit_protocol::NativeReadContext;

use culprit_model::replication::NativeReplicationSample;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum ReplicationFact {
    Native(Box<NativeReplicationSample>),
    Engine(EngineFact),
}
impl ReplicationFact {
    /// What a row that only one engine has says about itself. `None` for a row in the shared form.
    pub(crate) fn of_own_row<T>(&self, answer: impl FnOnce(&dyn ReplicationRow) -> T) -> Option<T> {
        let Self::Engine(fact) = self else { return None };
        fact.of_replication_row(answer)
    }

    pub fn key(&self) -> String {
        match self {
            Self::Native(row) => row.key.clone(),
            Self::Engine(_) => self.of_own_row(|row| row.key()).unwrap_or_default(),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Native(row) => row.is_valid(),
            Self::Engine(_) => self.of_own_row(|row| row.is_valid()).unwrap_or(false),
        }
    }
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
        if let Some(owner) = replication::view_owner(&self.source)? {
            visitor.claim(&owner)?;
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        let Ok(owner) = replication::view_owner(&self.source) else { return false };
        valid_key(&self.source)
            && self.fact.is_valid()
            && match self.fact.of_own_row(|row| row.accepts_source(&self.source)) {
                Some(accepted) => {
                    accepted
                        && owner
                            .is_none_or(|engine| culprit_protocol::require_capture_owner(&self.fact, &engine).is_ok())
                }
                None => !replication::requires_own_fact(&self.source),
            }
    }

    /// Whether it says nothing without the member of the server that answered.
    pub(super) fn needs_member(&self) -> bool {
        self.fact.of_own_row(|row| row.needs_member()).unwrap_or(false)
    }

    pub(super) fn was_given_by(&self, member: &EngineFact, context: &NativeReadContext) -> bool {
        let ReplicationFact::Engine(fact) = &self.fact else { return false };
        fact.was_given_by(member, context)
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() || culprit_protocol::require_capture_owner(self, &source.target.engine()).is_err() {
            return false;
        }
        if !self.needs_member() {
            return true;
        }
        let Ok(Some(member)) = source.answering_member() else { return false };
        source.snapshot_read_context().is_ok_and(|context| self.was_given_by(member, &context))
    }
}
