//! The scope of a recipe's cost evidence is independent of its later execution result.
use crate::{
    CollectionSubject, CollectionTarget, SourcePartition, capture_id,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
    source_observation::CollectionSource,
    source_read::SourceReadExecutionScope,
    valid_key,
};
use culprit_model::{Result, SharedResourceIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A recorded execution is identified by its original source and the selected recipe.
pub trait RecipeDiagnostic: DiagnosticSource + Clone {
    type Selector: PartialEq;
    fn recorded_selector(original: &DiagnosticScope<Self>) -> Option<Self::Selector>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum RecipeCostScope<Source> {
    Activity(DiagnosticScope<Source>),
    RecordedExecution(DiagnosticScope<Source>),
    NativeRead(SourceReadExecutionScope),
    SharedResource { target: SharedResourceIdentity, partition: SourcePartition, source: String },
}

impl<Source> From<DiagnosticScope<Source>> for RecipeCostScope<Source> {
    /// The oldest session changes from poll to poll, and what a read costs doesn't depend on it.
    fn from(mut scope: DiagnosticScope<Source>) -> Self {
        scope.hidden_start.iter_mut().for_each(|start| start.ran_since = None);
        Self::Activity(scope)
    }
}

impl<Source: RecipeDiagnostic> RecipeCostScope<Source> {
    pub fn from_diagnostic(original: &DiagnosticScope<Source>, selector: &Source::Selector) -> Self {
        if Source::recorded_selector(original).as_ref() == Some(selector) {
            Self::RecordedExecution(original.clone())
        } else {
            original.clone().into()
        }
    }

    pub fn from_shared(owner: &impl CollectionSource) -> Result<Self> {
        let (target, partition) = owner.target_partition();
        let CollectionTarget::Shared(target) = target else {
            return Err(culprit_model::locate_error!(invalid_page()));
        };
        Ok(Self::SharedResource {
            target: target.clone(),
            partition: partition.clone(),
            source: owner.source_name().into(),
        })
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::RecordedExecution(scope) => Source::recorded_selector(scope).is_some(),
            Self::Activity(scope) => scope.is_valid() && scope.target.database().is_some(),
            Self::NativeRead(scope) => scope.is_valid(),
            Self::SharedResource { target, partition, source } => {
                target.is_valid()
                    && valid_key(source)
                    && partition.is_valid_for(&CollectionTarget::Shared(target.clone()))
                    && matches!(partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                        if member == target)
            }
        }
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        capture_id(&("recipe-cost-scope-v1", self))
    }

    pub fn target(&self) -> CollectionTarget {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => scope.target.clone(),
            Self::NativeRead(scope) => scope.target(),
            Self::SharedResource { target, .. } => CollectionTarget::Shared(target.clone()),
        }
    }

    pub fn subject(&self) -> CollectionSubject {
        match self {
            Self::Activity(_) | Self::RecordedExecution(_) => CollectionSubject::Database,
            Self::NativeRead(scope) => scope.subject(),
            Self::SharedResource { target, .. } => CollectionSubject::Shared { resource: target.clone() },
        }
    }

    pub fn as_activity(&self) -> Option<&DiagnosticScope<Source>> {
        match self {
            Self::Activity(scope) => Some(scope),
            Self::SharedResource { .. } | Self::NativeRead(_) | Self::RecordedExecution(_) => None,
        }
    }

    pub fn partition(&self) -> &SourcePartition {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => &scope.partition,
            Self::NativeRead(scope) => scope.partition(),
            Self::SharedResource { partition, .. } => partition,
        }
    }

    pub fn source(&self) -> Option<&str> {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => Some(&scope.source),
            Self::NativeRead(_) => None,
            Self::SharedResource { source, .. } => Some(source),
        }
    }

    pub fn native_epoch(&self) -> Option<&str> {
        match self {
            Self::Activity(scope) | Self::RecordedExecution(scope) => scope.native_epoch.as_deref(),
            Self::NativeRead(scope) => scope.partition().native_epoch(),
            Self::SharedResource { partition: SourcePartition::InstanceLocal { epoch, .. }, .. } => epoch.as_deref(),
            Self::SharedResource { .. } => None,
        }
    }

    /// Whether the server that is asked is known. If it hides its start, that's enough for a question about a session, and
    /// for one that says what its answer has to show instead.
    pub fn names_its_server(&self) -> bool {
        match self {
            Self::Activity(scope) => scope.follows_sessions(),
            Self::NativeRead(scope) => scope.is_valid(),
            Self::RecordedExecution(_) | Self::SharedResource { .. } => {
                self.native_epoch().is_some() && self.partition().is_qualified()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostic_scope::DiagnosticPeriod;
    use culprit_model::{EngineId, NativeIdentity, SharedResourceKind};

    #[derive(Clone, PartialEq, Serialize)]
    struct Waits;
    impl DiagnosticSource for Waits {
        fn period(&self) -> DiagnosticPeriod {
            DiagnosticPeriod::Current
        }
    }
    impl RecipeDiagnostic for Waits {
        type Selector = ();
        fn recorded_selector(_: &DiagnosticScope<Self>) -> Option<()> {
            None
        }
    }

    /// Otherwise the cost of a read on one server decides whether another one may be asked.
    #[test]
    fn a_question_to_a_server_needs_its_name_and_the_run_that_it_is_in() {
        let server = SharedResourceIdentity {
            engine: EngineId::from_static("fixture"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("deployment"),
            native: NativeIdentity::new("one"),
        };
        let asked = |member: Option<&SharedResourceIdentity>, epoch: Option<&str>| {
            let partition = SourcePartition::InstanceLocal { member: member.cloned(), epoch: epoch.map(str::to_owned) };
            RecipeCostScope::<Waits>::SharedResource { target: server.clone(), partition, source: "waits".into() }
        };
        assert!(asked(Some(&server), Some("started")).names_its_server());
        assert!(!asked(Some(&server), None).names_its_server());
        assert!(!asked(None, Some("started")).names_its_server());
    }
}
