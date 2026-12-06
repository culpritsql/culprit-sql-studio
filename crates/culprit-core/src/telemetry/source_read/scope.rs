//! An admitted source read carries the acquisition authority required by its question.
use super::question::ReadAuthority;
use super::{
    CollectionDescription, CollectionTarget, DatabaseIdentity, DatabaseIdentityExt, Deserialize, NativeReadContext,
    NativeSourceReadScope, Result, Serialize, SharedResourceReadScope, SourcePartition, SourceReadQuestion, TS, hash,
    invalid,
};
use culprit_protocol::CollectionSubject;

/// A local database/process epoch is sufficient for local resources. It does not become a globally
/// portable database incarnation, a historical Query Store executor or a shared tempdb owner.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct LocalResourceReadScope {
    pub target: crate::DatabaseIdentity,
    pub partition: SourcePartition,
    pub database_writable: bool,
}
impl LocalResourceReadScope {
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        let CollectionTarget::Database(target) = &context.target else { return Err(crate::locate_error!(invalid())) };
        let value = Self {
            target: target.clone(),
            partition: context.partition.clone(),
            database_writable: context.database_writable.ok_or_else(|| crate::locate_error!(invalid()))?,
        };
        if !context.has_qualified_local_owner() || !value.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }
    pub fn is_valid(&self) -> bool {
        let target = CollectionTarget::Database(self.target.clone());
        target.is_valid()
            && self.partition.is_valid_for(&target)
            && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && self.partition.is_qualified()
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("local-resource-read-scope-v1", self.target.telemetry_id()?, &self.partition, self.database_writable))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.matches_original_context(context) && context.database_writable == Some(self.database_writable)
    }
    /// Historical updateability stays independently recorded/unknown. Only the new source execution requires
    /// its own known current role; an earlier role never grants or denies that new execution by itself.
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.has_qualified_local_owner()
            && context.target.database() == Some(&self.target)
            && context.partition == self.partition
    }
}

/// Closed native authority choices. Adding a question never weakens another family's identity requirement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "scope", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum SourceReadExecutionScope {
    Logical(NativeSourceReadScope),
    Local(LocalResourceReadScope),
    Shared(SharedResourceReadScope),
}
impl From<NativeSourceReadScope> for SourceReadExecutionScope {
    fn from(scope: NativeSourceReadScope) -> Self {
        Self::Logical(scope)
    }
}
impl SourceReadExecutionScope {
    /// A source's acquisition owner is independent of historical query/compile execution populations.
    pub fn context_from_source(source: &CollectionDescription) -> Result<NativeReadContext> {
        if !source.partition_is_consistent() {
            return Err(crate::locate_error!(invalid()));
        }
        if let Some(context) = source.observation.execution_context() {
            return Ok(context.clone());
        }
        if let Some(history) = source.query_history() {
            let context = history.acquisition_owner.as_deref().ok_or_else(|| crate::locate_error!(invalid()))?;
            if !history.is_valid() || context.target != source.target {
                return Err(crate::locate_error!(invalid()));
            }
            return Ok(context.clone());
        }
        source.activity_read_context().or_else(|_| source.snapshot_read_context())
    }
    pub fn from_context(question: SourceReadQuestion, context: &NativeReadContext) -> Result<Self> {
        let scope = match question.authority() {
            ReadAuthority::Logical => Self::Logical(NativeSourceReadScope::from_context(context)?),
            ReadAuthority::LocalOrShared if matches!(context.target, CollectionTarget::Shared(_)) => {
                Self::Shared(SharedResourceReadScope::from_context(context)?)
            }
            ReadAuthority::ReadableSecondary if context.database_writable != Some(false) => {
                return Err(crate::locate_error!(invalid()));
            }
            ReadAuthority::Local | ReadAuthority::LocalOrShared | ReadAuthority::ReadableSecondary => {
                Self::Local(LocalResourceReadScope::from_context(context)?)
            }
        };
        Ok(scope)
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Logical(scope) => scope.is_valid(),
            Self::Local(scope) => scope.is_valid(),
            Self::Shared(scope) => scope.is_valid(),
        }
    }
    pub fn accepts_question(&self, question: SourceReadQuestion) -> bool {
        self.is_valid()
            && match (self, question.authority()) {
                (Self::Local(_), ReadAuthority::ReadableSecondary) => self.database_writable() == Some(false),
                (Self::Logical(_), ReadAuthority::Logical)
                | (Self::Local(_), ReadAuthority::Local | ReadAuthority::LocalOrShared)
                | (Self::Shared(_), ReadAuthority::LocalOrShared) => true,
                _ => false,
            }
    }
    pub fn logical(&self) -> Option<&NativeSourceReadScope> {
        match self {
            Self::Logical(scope) => Some(scope),
            Self::Local(_) | Self::Shared(_) => None,
        }
    }
    pub fn target(&self) -> CollectionTarget {
        match self {
            Self::Logical(scope) => CollectionTarget::Database(scope.target.clone()),
            Self::Local(scope) => CollectionTarget::Database(scope.target.clone()),
            Self::Shared(scope) => CollectionTarget::Shared(scope.target.clone()),
        }
    }
    pub fn subject(&self) -> CollectionSubject {
        match self {
            Self::Logical(_) | Self::Local(_) => CollectionSubject::Database,
            Self::Shared(scope) => CollectionSubject::Shared { resource: scope.target.clone() },
        }
    }
    pub fn partition(&self) -> &SourcePartition {
        match self {
            Self::Logical(scope) => &scope.partition,
            Self::Local(scope) => &scope.partition,
            Self::Shared(scope) => &scope.partition,
        }
    }
    pub fn database_writable(&self) -> Option<bool> {
        match self {
            Self::Logical(scope) => Some(scope.database_writable),
            Self::Local(scope) => Some(scope.database_writable),
            Self::Shared(_) => None,
        }
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("source-read-execution-scope-v1", self))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Logical(scope) => scope.matches_context(context),
            Self::Local(scope) => scope.matches_context(context),
            Self::Shared(scope) => scope.matches_context(context),
        }
    }
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Logical(scope) => scope.matches_context(context),
            Self::Local(scope) => scope.matches_original_context(context),
            Self::Shared(scope) => scope.matches_context(context),
        }
    }
    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid() && target.telemetry_id().ok() == self.target().telemetry_id().ok()
    }
}
