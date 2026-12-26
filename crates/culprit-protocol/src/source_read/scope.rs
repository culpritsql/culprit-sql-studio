//! The scope admitted for a read is independent of historical execution populations.
use super::ReadQuestion;
use crate::{
    CollectionSubject, CollectionTarget, LocalResourceReadScope, NativeReadContext, SharedResourceReadScope,
    SourcePartition, capture_digest, collector_fleet::DiagnosticAnalysisIssue, invalid_page,
};
use culprit_model::{Result, SharedResourceKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Where a question can be asked. The engine declares it with the question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadAuthority {
    /// In the database of the original row, on the server that it was read on.
    Local,
    /// There too, or on a whole server or a pool of these kinds, if the original row is about one.
    LocalOrShared(&'static [SharedResourceKind]),
    ReadableSecondary,
}

impl ReadAuthority {
    fn covers(self, kind: SharedResourceKind) -> bool {
        matches!(self, Self::LocalOrShared(kinds) if kinds.contains(&kind))
    }
}

/// Closed native authority choices. Adding a question never weakens another family's identity requirement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "scope", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[expect(clippy::large_enum_variant, reason = "a request holds it in a box")]
pub enum SourceReadExecutionScope {
    Local(LocalResourceReadScope),
    Shared(SharedResourceReadScope),
}
impl From<LocalResourceReadScope> for SourceReadExecutionScope {
    fn from(scope: LocalResourceReadScope) -> Self {
        Self::Local(scope)
    }
}
impl SourceReadExecutionScope {
    pub fn supports_target(question: impl ReadQuestion, target: &CollectionTarget) -> bool {
        question.accepts_engine(&target.engine())
            && match target {
                CollectionTarget::Database(_) => true,
                CollectionTarget::Shared(resource) => question.policy().authority.covers(resource.kind),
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
        Self::under(question.policy().authority, context)
    }

    /// The scope of a read that ran, for an engine that knows what its own question needs.
    pub fn under(authority: ReadAuthority, context: &NativeReadContext) -> Result<Self> {
        match (authority, &context.target) {
            (_, CollectionTarget::Shared(resource)) if authority.covers(resource.kind) => {
                SharedResourceReadScope::from_context(context).map(Self::Shared)
            }
            (ReadAuthority::ReadableSecondary, _) if context.database_writable != Some(false) => {
                Err(culprit_model::locate_error!(invalid_page()))
            }
            _ => LocalResourceReadScope::from_context(context).map(Self::Local),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Local(scope) => scope.is_valid(),
            Self::Shared(scope) => scope.is_valid(),
        }
    }
    pub fn accepts_question(&self, question: impl ReadQuestion) -> bool {
        self.is_valid()
            && question.accepts_engine(match self {
                Self::Local(scope) => &scope.target.engine,
                Self::Shared(scope) => &scope.target.engine,
            })
            && match (self, question.policy().authority) {
                (Self::Local(_), ReadAuthority::ReadableSecondary) => self.database_writable() == Some(false),
                (Self::Local(_), ReadAuthority::Local | ReadAuthority::LocalOrShared(_)) => true,
                (Self::Shared(scope), authority) => authority.covers(scope.target.kind),
            }
    }
    pub fn local(&self) -> Option<&LocalResourceReadScope> {
        match self {
            Self::Local(scope) => Some(scope),
            Self::Shared(_) => None,
        }
    }
    pub fn target(&self) -> CollectionTarget {
        match self {
            Self::Local(scope) => CollectionTarget::Database(scope.target.clone()),
            Self::Shared(scope) => CollectionTarget::Shared(scope.target.clone()),
        }
    }
    pub fn subject(&self) -> CollectionSubject {
        match self {
            Self::Local(_) => CollectionSubject::Database,
            Self::Shared(scope) => CollectionSubject::Shared { resource: scope.target.clone() },
        }
    }
    pub fn partition(&self) -> &SourcePartition {
        match self {
            Self::Local(scope) => &scope.partition,
            Self::Shared(scope) => &scope.partition,
        }
    }
    pub fn database_writable(&self) -> Option<bool> {
        match self {
            Self::Local(scope) => Some(scope.database_writable),
            Self::Shared(_) => None,
        }
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        capture_digest(&("source-read-execution-scope-v1", self))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Local(scope) => scope.matches_context(context),
            Self::Shared(scope) => scope.matches_context(context),
        }
    }
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Local(scope) => scope.matches_original_context(context),
            Self::Shared(scope) => scope.matches_context(context),
        }
    }
    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid() && self.target().same_resource(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_read::{QuestionDefinition, ReadPolicy, ReadSource, SnapshotQuestion, SnapshotRows};
    use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity};

    const ENGINE: EngineId = EngineId::from_static("primary");

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Question(ReadAuthority);
    type Scope = SourceReadExecutionScope;

    impl ReadQuestion for Question {
        type Dataset = ();
        fn admission_owner(&self) -> Option<EngineId> {
            Some(ENGINE)
        }
        fn contract(self) -> QuestionDefinition<()> {
            let policy = ReadPolicy {
                order: 0,
                authority: self.0,
                source: ReadSource::Collection,
                needs_live_episode: false,
                prompt: None,
                missing_right: None,
                without_answer: |why| why,
            };
            QuestionDefinition::Snapshot(SnapshotQuestion { policy, dataset: (), rows: SnapshotRows::Unscoped })
        }
        fn admit_before(self) -> Option<Self> {
            None
        }
    }

    fn server(incarnation: Option<&str>, epoch: Option<&str>, writable: bool) -> NativeReadContext {
        let mut database = DatabaseIdentity::server(ENGINE, "orders", "fixture.invalid", 5432, None);
        database.incarnation = incarnation.map(String::from);
        let member = SharedResourceIdentity {
            engine: ENGINE,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new("member"),
        };
        NativeReadContext {
            target: database.into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(String::from) },
            observed_from: "2026-11-15T12:00:00Z".into(),
            observed_until: "2026-11-15T12:00:01Z".into(),
            database_writable: Some(writable),
        }
    }

    /// A failover can change the role of a database and leave its server and the process as they were.
    #[test]
    fn a_question_from_before_a_failover_is_not_answered_in_the_other_role() {
        let anywhere = ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]);
        for authority in [ReadAuthority::Local, anywhere, ReadAuthority::ReadableSecondary] {
            let now = server(None, Some("started"), false);
            let scope = Scope::from_context(Question(authority), &now).unwrap();
            for (role, asked, answered) in [(Some(false), true, true), (Some(true), false, false), (None, true, false)]
            {
                let context = NativeReadContext { database_writable: role, ..now.clone() };
                assert_eq!(scope.matches_original_context(&context), asked, "{authority:?} {role:?}");
                assert_eq!(scope.matches_context(&context), answered, "{authority:?} {role:?}");
            }
        }
    }

    /// The database of an ordinary server has no identity of its own. The server and its start identify it.
    #[test]
    fn a_question_goes_to_a_database_with_and_without_an_identity_of_its_own() {
        use crate::collector_fleet::MissingIdentity::Epoch;
        let (local, secondary) = (Question(ReadAuthority::Local), Question(ReadAuthority::ReadableSecondary));
        let without_start = DiagnosticAnalysisIssue::MissingNativeIdentity { part: Epoch };
        for incarnation in [None, Some("id")] {
            assert!(Scope::from_context(local, &server(incarnation, Some("started"), true)).is_ok());
            assert!(Scope::from_context(local, &server(incarnation, None, true)).is_err());
            assert_eq!(Scope::refusal(local, &server(incarnation, None, true)), without_start);
            let writable = server(incarnation, Some("started"), true);
            assert_eq!(Scope::refusal(secondary, &writable), DiagnosticAnalysisIssue::SourceChanged);
        }
    }

    /// The incident is about the server, and so is the question. Only the engine knows which of its questions fit that.
    #[test]
    fn a_question_about_a_whole_server_goes_out_only_if_the_engine_declares_that_kind() {
        let database = server(Some("id"), Some("started"), true);
        let SourcePartition::InstanceLocal { member: Some(whole), .. } = &database.partition else { panic!() };
        let target = CollectionTarget::Shared(whole.clone());
        let context = NativeReadContext { target, database_writable: None, ..database.clone() };
        let of = |kinds| Question(ReadAuthority::LocalOrShared(kinds));
        let asked = of(&[SharedResourceKind::Instance]);
        let scope = Scope::from_context(asked, &context).unwrap();
        assert!(scope.accepts_question(asked) && scope.matches_context(&context));
        assert_eq!(scope.target(), context.target);
        for other in [of(&[SharedResourceKind::Pool]), of(&[]), Question(ReadAuthority::Local)] {
            assert!(!Scope::supports_target(other, &context.target) && !scope.accepts_question(other));
            assert!(Scope::from_context(other, &context).is_err());
            assert_eq!(Scope::refusal(other, &context), DiagnosticAnalysisIssue::Unsupported);
        }
        assert!(matches!(Scope::from_context(asked, &database), Ok(Scope::Local(_))), "or about one database of it");
    }
}
