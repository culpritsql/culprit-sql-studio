//! A statement that an incident names, with what its requests had of the resource that ran short.
use super::statement_definitions::admits_selection;
use crate::plan_cache::runtime::CachedStatementLocator;
use culprit_model::{ActivityKey, Counter};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct NamedStatement {
    pub locator: CachedStatementLocator,
    pub had: StatementShare,
}

/// All of it was counted by one read of the server.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "resource", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum StatementShare {
    /// Query memory that the server had reserved for its requests, and how much others of them waited for.
    QueryMemory { holding: MemoryRequests, waiting: MemoryRequests },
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
        let StatementShare::QueryMemory { holding, waiting } = &self.had;
        holding.is_valid() && waiting.is_valid() && holding.requests + waiting.requests > 0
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
