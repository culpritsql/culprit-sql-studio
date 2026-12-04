//! Native MySQL Performance Schema statement and stage events retain parentage without implying completion.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::MYSQL;

pub use culprit_mysql_knowledge::request_work::{
    MysqlCurrentRequestWork, MysqlStageEvent, MysqlStageObservation, MysqlStageUnavailable,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MysqlCurrentRequestWorkObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    /// Request schema and session default schema are different source facts.
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub work: Box<MysqlCurrentRequestWork>,
}

impl MysqlCurrentRequestWorkObservation {
    pub fn is_valid(&self) -> bool {
        valid_request_work_envelope(
            &self.observed_at,
            &self.actor,
            &self.database,
            self.scope,
            &self.statement_identity,
            &self.statement,
            CurrentRequestWorkProfile::MysqlStatementEvent,
        ) && self.work.is_valid()
            && self.actor.session.generation == self.work.thread_id
            && self.actor.request.as_ref().is_some_and(|request| {
                request.id == self.work.statement_event_id && request.generation == self.work.timer_start_ps
            })
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope)
    }

    pub fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        request_work_fits_source(CurrentRequestWorkProfile::MysqlStatementEvent, source, |context, result| {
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
        redact_request_statement(&mut self.statement, crate::engines::native_policy::mysql().grammar());
    }

    pub fn into_observation(self, source: impl Into<crate::SourceId>) -> Result<crate::Observation> {
        let key = self.key()?;
        let obs = crate::Observation::engine_sample(
            source,
            key,
            crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::CurrentRequestWork(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
