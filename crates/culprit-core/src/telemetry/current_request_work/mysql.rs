//! Native MySQL Performance Schema statement and stage events retain parentage without implying completion.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::MYSQL;

const MAX_NATIVE_STAGE_NAME_BYTES: usize = 512;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MysqlStageUnavailable {
    InstrumentationDisabled,
    PermissionDenied,
    Unsupported,
    NotCollected,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MysqlStageEvent {
    pub thread_id: String,
    pub event_id: String,
    pub nesting_event_id: String,
    pub nesting_event_type: String,
    pub event_name: String,
    /// Native picosecond timers have a native origin and may be unavailable for an untimed stage.
    pub timer_start_ps: Option<String>,
    pub timer_wait_ps: Option<String>,
    /// Native stage work units, not bytes or a fraction of the whole statement's completion.
    pub work_completed: Option<String>,
    pub work_estimated: Option<String>,
}

impl MysqlStageEvent {
    fn belongs_to(&self, request: &MysqlCurrentRequestWork) -> bool {
        self.thread_id == request.thread_id
            && self.nesting_event_id == request.statement_event_id
            && self.nesting_event_type == "STATEMENT"
            && positive_id(&self.event_id)
            && self.event_id != self.nesting_event_id
            && !self.event_name.is_empty()
            && self.event_name.len() <= MAX_NATIVE_STAGE_NAME_BYTES
            && !self.event_name.chars().any(char::is_control)
            && [&self.timer_start_ps, &self.timer_wait_ps, &self.work_completed, &self.work_estimated]
                .into_iter()
                .flatten()
                .all(|value| exact_counter(value))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MysqlStageObservation {
    Observed {
        event: Box<MysqlStageEvent>,
    },
    NotObserved,
    Unavailable {
        reason: MysqlStageUnavailable,
    },
    /// A current thread's stage did not establish parentage to the selected statement event.
    Unlinked,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MysqlCurrentRequestWork {
    pub thread_id: String,
    pub statement_event_id: String,
    pub timer_start_ps: String,
    pub timer_wait_ps: Option<String>,
    pub rows_examined: Option<String>,
    pub rows_sent: Option<String>,
    pub created_tmp_tables: Option<String>,
    pub created_tmp_disk_tables: Option<String>,
    pub sort_merge_passes: Option<String>,
    pub stage: MysqlStageObservation,
}

impl MysqlCurrentRequestWork {
    pub fn is_valid(&self) -> bool {
        positive_id(&self.thread_id)
            && positive_id(&self.statement_event_id)
            && exact_counter(&self.timer_start_ps)
            && [
                &self.timer_wait_ps,
                &self.rows_examined,
                &self.rows_sent,
                &self.created_tmp_tables,
                &self.created_tmp_disk_tables,
                &self.sort_merge_passes,
            ]
            .into_iter()
            .flatten()
            .all(|value| exact_counter(value))
            && match &self.stage {
                MysqlStageObservation::Observed { event } => event.belongs_to(self),
                _ => true,
            }
    }

    pub(super) fn matches_actor(&self, actor: &ActivityKey) -> bool {
        actor.session.generation == self.thread_id
            && actor.request.as_ref().is_some_and(|request| {
                request.id == self.statement_event_id && request.generation == self.timer_start_ps
            })
    }
}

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
            && self.work.matches_actor(&self.actor)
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
