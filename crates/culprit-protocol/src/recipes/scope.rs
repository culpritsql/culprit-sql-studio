//! The scope of a recipe's cost evidence is independent of its later execution result.
use crate::{
    CollectionSubject, CollectionTarget, SourcePartition, capture_id,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
    source_observation::CollectionSource,
    source_read::SourceReadExecutionScope,
    valid_key,
};
use culprit_model::{Result, SharedResourceIdentity, SharedResourceKind};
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

/// Whose requests a poll saw: those of a database, or everybody on a server. A follow-up asks about the same.
fn of_activity(target: &CollectionTarget) -> Option<CollectionSubject> {
    match target {
        CollectionTarget::Database(_) => Some(CollectionSubject::Database),
        CollectionTarget::Shared(server) if server.kind == SharedResourceKind::Instance => {
            Some(CollectionSubject::Shared { resource: server.clone() })
        }
        CollectionTarget::Shared(_) | CollectionTarget::ConfiguredConnection(_) => None,
    }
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
            Self::Activity(scope) => scope.is_valid() && of_activity(&scope.target).is_some(),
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
            Self::Activity(scope) => of_activity(&scope.target).unwrap_or(CollectionSubject::Database),
            Self::RecordedExecution(_) => CollectionSubject::Database,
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
    use crate::{
        ActivityPopulation,
        diagnostic_scope::{DiagnosticPeriod, DiagnosticPopulation},
    };
    use culprit_model::{DatabaseIdentity, EngineId, MeasurementScope, NativeIdentity, SharedResourceKind};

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

    /// A poll sees the requests of a database or of a whole server. Of a pool or a node nobody lists them.
    #[test]
    fn a_question_about_a_request_belongs_to_a_database_or_to_a_whole_server() {
        let engine = EngineId::from_static("fixture");
        let server = |kind| SharedResourceIdentity {
            engine: engine.clone(),
            kind,
            namespace: NativeIdentity::new("deployment"),
            native: NativeIdentity::new("one"),
        };
        let asked = |target: CollectionTarget, source: &str| {
            let member = match &target {
                CollectionTarget::Shared(server) => server.clone(),
                _ => server(SharedResourceKind::Instance),
            };
            let scope = DiagnosticScope::<Waits> {
                target,
                partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("started".into()) },
                source: source.into(),
                population: DiagnosticPopulation::Activity { population: ActivityPopulation::ClientBackends },
                measurement_scope: MeasurementScope::Server,
                native_epoch: Some("started".into()),
                only_writer: false,
                hidden_start: None,
            };
            (scope.is_valid(), RecipeCostScope::from(scope).is_valid())
        };
        let database = || DatabaseIdentity::server(engine.clone(), "shop", "db.example.test", 1000, None).into();
        assert_eq!(asked(database(), "activity"), (true, true));
        assert_eq!(asked(database(), ""), (false, false), "nobody knows what the poll read");
        let shared = |kind| asked(CollectionTarget::Shared(server(kind)), "activity");
        assert_eq!(shared(SharedResourceKind::Instance), (true, true));
        assert_eq!(shared(SharedResourceKind::Pool), (true, false));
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
