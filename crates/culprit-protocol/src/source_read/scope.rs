//! The scope admitted for a read is independent of historical execution populations.
use super::ReadQuestion;
use crate::{
    CollectionSubject, CollectionTarget, LocalResourceReadScope, NativeReadContext, NativeSourceReadScope,
    SourcePartition, capture_digest, collector_fleet::DiagnosticAnalysisIssue, invalid_page,
};
use culprit_model::{Result, SharedResourceIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A logical identity, a local physical owner, or a separately qualified shared resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadAuthority {
    Logical,
    Local,
    LocalOrShared,
    ReadableSecondary,
}

/// Native workers own eligibility for shared resources and the process identity that qualifies them.
pub trait SharedReadAuthority: Sized + PartialEq {
    fn accepts_target(target: &SharedResourceIdentity) -> bool;
    fn from_context(context: &NativeReadContext) -> Result<Self>;
    fn is_valid(&self) -> bool;
    fn target(&self) -> &SharedResourceIdentity;
    fn partition(&self) -> &SourcePartition;

    fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid() && Self::from_context(context).is_ok_and(|actual| actual == *self)
    }
}

/// Closed native authority choices. Adding a question never weakens another family's identity requirement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "scope", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceReadExecutionScope<Shared> {
    Logical(NativeSourceReadScope),
    Local(LocalResourceReadScope),
    Shared(Shared),
}
impl<Shared> From<NativeSourceReadScope> for SourceReadExecutionScope<Shared> {
    fn from(scope: NativeSourceReadScope) -> Self {
        Self::Logical(scope)
    }
}
impl<Shared: SharedReadAuthority> SourceReadExecutionScope<Shared> {
    pub fn supports_target(question: impl ReadQuestion, target: &CollectionTarget) -> bool {
        question.accepts_engine(&target.engine())
            && match target {
                CollectionTarget::Database(_) => true,
                CollectionTarget::Shared(resource) => {
                    question.policy().authority == ReadAuthority::LocalOrShared && Shared::accepts_target(resource)
                }
                CollectionTarget::ConfiguredConnection(_) => false,
            }
    }

    /// Why [`Self::from_context`] refuses: a part that isn't recorded, or a server in a state the question excludes.
    pub fn refusal(question: impl ReadQuestion, context: &NativeReadContext) -> DiagnosticAnalysisIssue {
        if !Self::supports_target(question, &context.target) {
            return DiagnosticAnalysisIssue::Unsupported;
        }
        match context.missing_part() {
            Some(part) => DiagnosticAnalysisIssue::MissingNativeIdentity { part },
            None => DiagnosticAnalysisIssue::SourceChanged,
        }
    }

    pub fn from_context(question: impl ReadQuestion, context: &NativeReadContext) -> Result<Self> {
        if !Self::supports_target(question, &context.target) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        match question.policy().authority {
            ReadAuthority::Logical => NativeSourceReadScope::from_context(context).map(Self::Logical),
            ReadAuthority::LocalOrShared if matches!(context.target, CollectionTarget::Shared(_)) => {
                Shared::from_context(context).map(Self::Shared)
            }
            ReadAuthority::ReadableSecondary if context.database_writable != Some(false) => {
                Err(culprit_model::locate_error!(invalid_page()))
            }
            ReadAuthority::Local | ReadAuthority::LocalOrShared | ReadAuthority::ReadableSecondary => {
                LocalResourceReadScope::from_context(context).map(Self::Local)
            }
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Logical(scope) => scope.is_valid(),
            Self::Local(scope) => scope.is_valid(),
            Self::Shared(scope) => scope.is_valid(),
        }
    }
    pub fn accepts_question(&self, question: impl ReadQuestion) -> bool {
        self.is_valid()
            && question.accepts_engine(match self {
                Self::Logical(scope) => &scope.target.engine,
                Self::Local(scope) => &scope.target.engine,
                Self::Shared(scope) => &scope.target().engine,
            })
            && match (self, question.policy().authority) {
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
            Self::Shared(scope) => CollectionTarget::Shared(scope.target().clone()),
        }
    }
    pub fn subject(&self) -> CollectionSubject {
        match self {
            Self::Logical(_) | Self::Local(_) => CollectionSubject::Database,
            Self::Shared(scope) => CollectionSubject::Shared { resource: scope.target().clone() },
        }
    }
    pub fn partition(&self) -> &SourcePartition {
        match self {
            Self::Logical(scope) => &scope.partition,
            Self::Local(scope) => &scope.partition,
            Self::Shared(scope) => scope.partition(),
        }
    }
    pub fn database_writable(&self) -> Option<bool> {
        match self {
            Self::Logical(scope) => Some(scope.database_writable),
            Self::Local(scope) => Some(scope.database_writable),
            Self::Shared(_) => None,
        }
    }
    pub fn key(&self) -> Result<String>
    where
        Shared: Serialize,
    {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        capture_digest(&("source-read-execution-scope-v1", self))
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
        self.is_valid() && self.target().same_resource(target)
    }
}
