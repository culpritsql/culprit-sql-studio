//! Native YugabyteDB YSQL index-backfill progress counters.
use super::*;

pub(super) const ENGINE: crate::EngineId = crate::engine_ids::YUGABYTE;

pub use culprit_yugabyte_knowledge::maintenance_progress::YsqlIndexBuildProgress;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[ts(export)]
pub struct YsqlMaintenanceProgressObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub statement: Option<NativeIdentity>,
    /// OIDs are native references inside this read's database/member context, not object incarnation proofs.
    pub database_oid: String,
    pub relation_oid: String,
    /// Native zero is retained.
    pub index_oid: Option<String>,
    pub command: MaintenanceCommand,
    pub phase: String,
    pub progress: Box<YsqlIndexBuildProgress>,
}

impl YsqlMaintenanceProgressObservation {
    pub fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        maintenance_fits_source(source, |context, result| self.matches_result(context, result))
    }

    pub(crate) fn matches_result(&self, context: &NativeReadContext, result: &FocusedRequestResult) -> bool {
        maintenance_matches_result(
            self.is_valid(),
            ENGINE,
            &self.actor,
            self.statement.as_ref(),
            &self.observed_at,
            context,
            result,
        )
    }

    pub fn is_valid(&self) -> bool {
        valid_maintenance_envelope(
            &self.observed_at,
            &self.actor,
            self.statement.as_ref(),
            &self.database_oid,
            &self.relation_oid,
            self.index_oid.as_deref(),
            true,
            &self.phase,
        ) && self.command.is_index_build()
            && self.progress.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        maintenance_key(
            self.is_valid(),
            &self.actor,
            &self.database_oid,
            &self.relation_oid,
            &self.index_oid,
            self.command,
            "ysql-index-build",
        )
    }

    pub fn relation_reference(&self) -> Option<NativeIdentity> {
        maintenance_relation_reference(&self.relation_oid, &self.database_oid)
    }

    pub fn index_reference(&self) -> Option<NativeIdentity> {
        maintenance_index_reference(self.index_oid.as_deref(), &self.database_oid)
    }

    pub fn into_observation(self, source: impl Into<crate::SourceId>) -> Result<crate::Observation> {
        let key = self.key()?;
        let obs = crate::Observation::engine_sample(
            source,
            key,
            crate::facts::EngineFact::Yugabyte(crate::facts::YugabyteFact::MaintenanceProgress(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
