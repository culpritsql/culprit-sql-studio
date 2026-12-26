//! A statement that an incident names, with what its requests had of the resource that ran short.
use super::statement_definitions::admits_selection;
use crate::{
    plan_cache::runtime::CachedStatementLocator,
    request_work::{
        participant::RequestObservation,
        task_space::{TaskRequestContext, TaskSpaceObservation},
    },
};
use culprit_model::{ActivityKey, Counter, NativeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct NamedStatement {
    pub locator: CachedStatementLocator,
    pub had: StatementShare,
}

/// One read of the server counted all of it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "resource", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum StatementShare {
    /// Query memory that the server had reserved for its requests, and how much others of them waited for.
    QueryMemory { holding: MemoryRequests, waiting: MemoryRequests },
    /// What one task of a request still kept in tempdb. The server counts it for the whole request, so an earlier
    /// statement of the same batch can have used a part of it.
    TemporarySpace(TemporaryShare),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TemporaryShare {
    pub request: ActivityKey,
    /// For sorts, hash joins, spools and other work of the server.
    pub internal_bytes: Counter,
    /// For temporary tables and table variables.
    pub user_bytes: Counter,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MemoryRequests {
    pub requests: u32,
    /// Of all of them together. A request whose amount the server didn't say adds nothing.
    pub kibibytes: Counter,
    /// The one with the most.
    #[ts(optional = nullable)]
    pub largest: Option<ActivityKey>,
}

impl TemporaryShare {
    fn bytes(&self) -> u64 {
        self.internal_bytes.get().saturating_add(self.user_bytes.get())
    }
}

impl MemoryRequests {
    pub(crate) const NONE: Self = Self { requests: 0, kibibytes: Counter::new(0), largest: None };

    pub(crate) fn add(&mut self, request: &ActivityKey, kibibytes: Option<Counter>) {
        self.requests += 1;
        self.kibibytes = Counter::new(self.kibibytes.get().saturating_add(kibibytes.map_or(0, Counter::get)));
        self.largest.get_or_insert_with(|| request.clone());
    }

    fn is_valid(&self) -> bool {
        (self.requests > 0) == self.largest.is_some() && (self.requests > 0 || self.kibibytes.get() == 0)
    }
}

impl NamedStatement {
    fn has_a_share(&self) -> bool {
        match &self.had {
            StatementShare::QueryMemory { holding, waiting } => {
                holding.is_valid() && waiting.is_valid() && holding.requests + waiting.requests > 0
            }
            StatementShare::TemporarySpace(share) => {
                share.request.is_valid() && share.request.request.is_some() && share.bytes() > 0
            }
        }
    }

    /// The statement that a task worked on both before and after its space was counted.
    pub fn of_task<Request: RequestObservation>(task: &TaskSpaceObservation<Request>) -> Option<Self> {
        let is_checked = task.request_context() == TaskRequestContext::CheckedAtBounds;
        let request = task.request.as_ref().filter(|request| is_checked && request.has_established_session())?;
        let statement = task.statement_identity.as_ref().filter(|own| request.statement_identity() == Some(own))?;
        let (user, internal) = task.retained_objects()?;
        Some(Self {
            locator: CachedStatementLocator::observed(statement, task.plan_identity.as_ref()?)?,
            had: StatementShare::TemporarySpace(TemporaryShare {
                request: request.key().clone(),
                internal_bytes: Counter::new(internal),
                user_bytes: Counter::new(user),
            }),
        })
    }

    /// Whether this request kept the space while it worked on this statement.
    pub(super) fn is_kept_by(&self, request: &ActivityKey, statement: &NativeIdentity) -> bool {
        let StatementShare::TemporarySpace(share) = &self.had else { return false };
        let own = CachedStatementLocator::of(statement, self.locator.plan_handle.clone());
        share.request == *request && own.is_some_and(|own| own.is_same(&self.locator))
    }

    /// One question can be about all of them.
    pub fn are_askable(statements: &[Self]) -> bool {
        admits_selection(statements.iter().map(|statement| &statement.locator))
            && statements.iter().all(Self::has_a_share)
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture {
    use super::*;
    use crate::{
        source_read::prerequisite::MssqlPrerequisite, sources::CURRENT_REQUEST_MEMORY,
        test_support::page_waits::reference,
    };
    use culprit_model::NativeActivityIdentity;
    use culprit_protocol::NativeRecordIdentity;

    /// The question about these statements, from an answer about query memory that names them.
    pub fn asked_after_answer<Row>(statements: Vec<NamedStatement>) -> MssqlPrerequisite<Row> {
        let source = CURRENT_REQUEST_MEMORY.name.into();
        let observation = reference(NativeRecordIdentity::Operational { source, key: "waiting-grant".into() }, 0);
        MssqlPrerequisite::AnsweredStatements { observation: Box::new(observation), statements }
    }

    /// The statement of a request of this session, which has a megabyte of query memory reserved.
    pub fn held_by(session: &str, locator: CachedStatementLocator) -> NamedStatement {
        let native = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T07:00:00.003".into() };
        let request = ActivityKey { session: native(session), request: Some(native("0")), transaction: None };
        let mut holding = MemoryRequests::NONE;
        holding.add(&request, Some(Counter::new(1024)));
        NamedStatement { locator, had: StatementShare::QueryMemory { holding, waiting: MemoryRequests::NONE } }
    }
}

#[cfg(test)]
mod tests;
