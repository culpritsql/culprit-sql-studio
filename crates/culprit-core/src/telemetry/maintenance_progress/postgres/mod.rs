//! Native PostgreSQL maintenance progress populations retain their own units and command semantics.
use super::*;

mod wait;
pub use wait::*;

pub(super) const ENGINE: crate::EngineId = crate::engine_ids::POSTGRES;

pub use culprit_postgres_knowledge::maintenance_progress::{
    PostgresAnalyzeProgress, PostgresClusterProgress, PostgresIndexBuildProgress, PostgresMaintenanceWork,
    PostgresVacuumProgress,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[ts(export)]
pub struct PostgresMaintenanceProgressObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub statement: Option<NativeIdentity>,
    /// OIDs are native references inside this read's database/member context, not object incarnation proofs.
    pub database_oid: String,
    pub relation_oid: String,
    /// Native zero is retained, notably for a non-concurrent PostgreSQL CREATE INDEX.
    pub index_oid: Option<String>,
    pub command: MaintenanceCommand,
    pub phase: String,
    pub work: PostgresMaintenanceWork,
}

impl PostgresMaintenanceProgressObservation {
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
            self.work.has_index_reference(),
            &self.phase,
        ) && self.work.accepts_command(self.command)
            && self.work.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        maintenance_key(
            self.is_valid(),
            &self.actor,
            &self.database_oid,
            &self.relation_oid,
            &self.index_oid,
            self.command,
            self.work.kind(),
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
            crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::MaintenanceProgress(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
