//! COPY reports command-local counters, not a native phase or completion of the request.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::POSTGRES;

pub(super) fn postgres_actor_is_valid(actor: &ActivityKey) -> bool {
    actor
        .session
        .id
        .parse::<u32>()
        .is_ok_and(|pid| pid > 0 && pid <= i32::MAX as u32 && pid.to_string() == actor.session.id)
        && canonical_time(&actor.session.generation).is_ok()
        && actor
            .request
            .as_ref()
            .is_some_and(|request| request.id == "statement" && canonical_time(&request.generation).is_ok())
        && actor.transaction.is_none()
}

pub use culprit_postgres_knowledge::request_work::{PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresCopyWorkObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    /// Request schema and session default schema are different source facts.
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub progress: Box<PostgresCopyProgress>,
}

impl PostgresCopyWorkObservation {
    pub fn is_valid(&self) -> bool {
        valid_request_work_envelope(
            &self.observed_at,
            &self.actor,
            &self.database,
            self.scope,
            &self.statement_identity,
            &self.statement,
            CurrentRequestWorkProfile::PostgresCopy,
        ) && self.progress.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope)
    }

    pub fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        request_work_fits_source(CurrentRequestWorkProfile::PostgresCopy, source, |context, result| {
            self.matches_result(context, result)
        })
    }

    pub(crate) fn matches_result(&self, context: &NativeReadContext, result: &FocusedRequestResult) -> bool {
        request_work_matches_result(
            self.is_valid(),
            ENGINE,
            &self.database,
            &self.actor,
            &self.statement_identity,
            &self.observed_at,
            context,
            result,
        )
    }

    pub fn redact(&mut self) {
        redact_request_statement(&mut self.statement, crate::engines::native_policy::postgres().grammar());
    }

    pub fn into_observation(self, source: impl Into<crate::SourceId>) -> Result<crate::Observation> {
        let key = self.key()?;
        let obs = crate::Observation::engine_sample(
            source,
            key,
            crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::CurrentRequestWork(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
