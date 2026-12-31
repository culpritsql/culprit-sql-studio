//! An admitted profile has one approval lifetime. Each opened reader binds its own native connection.
use super::{NativeProfileApproval, NativeProfileGuard, changed};
use culprit_model::{
    Result,
    error_detail::CollectionStop,
    identity::{SharedResourceIdentity, SharedResourceKind},
    valid_digest,
};
pub use culprit_protocol::ProfileSelection;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, RecipePurpose, SourcePartition,
    diagnostic_scope::DiagnosticScope,
    recipes::{BuiltinRecipeSafety, RecipeCostReceipt, RecipeCostScope, RecipeDescriptor},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// A structural request for one approved source profile, independent of any episode or affected request.
/// It is deliberately not serializable or constructible by deserializing configuration. The selected provider
/// registration still authenticates the installed original approval before native construction and must bind
/// this expectation inside the existing native reader before its source work, including the final recheck.
#[derive(Clone)]
pub struct SourceProfileAdmission<S: ProfileSelection> {
    original: Arc<OriginalProfile<S>>,
    definitions: Option<culprit_protocol::query_definitions::hydration::HistoryDefinitions>,
}

struct OriginalProfile<S: ProfileSelection> {
    route_revision: String,
    approval: SourceProfileApproval<S>,
    budget: CollectionBudget,
    check_approval: Box<dyn Fn() -> bool + Send + Sync>,
    retired: AtomicBool,
}

enum SourceProfileApproval<S: ProfileSelection> {
    Measured(Box<RecipeCostReceipt<S, S::Scope, S::Work>>),
    Builtin { policy: Box<BuiltinRecipeSafety<S>>, scope: Option<Box<S::Scope>> },
}

impl<S: ProfileSelection> SourceProfileAdmission<S> {
    pub fn new(
        route_revision: String,
        qualification: RecipeCostReceipt<S, S::Scope, S::Work>,
        budget: CollectionBudget,
        approval_is_active: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::validate_route(&route_revision, &budget)?;
        if !qualification.is_valid()
            || qualification.purpose != RecipePurpose::Baseline
            || budget.intersection(&qualification.tested_budget) != budget
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let approval = SourceProfileApproval::Measured(Box::new(qualification));
        Ok(Self::admitted(route_revision, approval, budget, approval_is_active))
    }

    pub fn for_builtin(
        route_revision: String,
        policy: BuiltinRecipeSafety<S>,
        scope: Option<S::Scope>,
        budget: CollectionBudget,
        approval_is_active: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::validate_route(&route_revision, &budget)?;
        if !policy.is_valid()
            || budget.intersection(&policy.budget) != budget
            || !match &scope {
                None => policy.purpose.serves(RecipePurpose::Baseline),
                Some(scope) => policy.matches_execution_scope(scope),
            }
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let approval = SourceProfileApproval::Builtin { policy: Box::new(policy), scope: scope.map(Box::new) };
        Ok(Self::admitted(route_revision, approval, budget, approval_is_active))
    }

    fn validate_route(revision: &str, budget: &CollectionBudget) -> Result<()> {
        budget.validate()?;
        if !valid_digest(revision) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }

    fn admitted(
        route_revision: String,
        approval: SourceProfileApproval<S>,
        budget: CollectionBudget,
        check_approval: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        let original = OriginalProfile {
            route_revision,
            approval,
            budget,
            check_approval: Box::new(check_approval),
            retired: AtomicBool::new(false),
        };
        Self { original: Arc::new(original), definitions: None }
    }

    /// Scope the verified lookup to this reader. The original source approval is shared,
    /// and never retains the queue or any of its pending observations.
    pub fn with_history_definitions(
        mut self,
        index: culprit_protocol::query_definitions::hydration::HistoryDefinitions,
    ) -> Self {
        self.definitions = Some(index);
        self
    }

    pub fn history_definitions(&self) -> Option<&culprit_protocol::query_definitions::hydration::HistoryDefinitions> {
        self.definitions.as_ref()
    }

    pub fn approval_is_active(&self) -> bool {
        self.original.approval_is_active()
    }

    /// Supervise an already selected source using this exact revocable approval.
    pub fn watch_source<D: super::ProfileDomain<Request = S::Request>>(
        &self,
        source: Box<dyn culprit_protocol::CaptureSource<D>>,
    ) -> Box<dyn culprit_protocol::CaptureSource<D>> {
        super::source::watch_approval(source, self.original.clone())
    }

    pub fn route_revision(&self) -> &str {
        &self.original.route_revision
    }

    pub fn qualification(&self) -> Option<&RecipeCostReceipt<S, S::Scope, S::Work>> {
        match &self.original.approval {
            SourceProfileApproval::Measured(receipt) => Some(receipt),
            _ => None,
        }
    }
    pub fn builtin_policy(&self) -> Option<&BuiltinRecipeSafety<S>> {
        match &self.original.approval {
            SourceProfileApproval::Builtin { policy, .. } => Some(policy),
            _ => None,
        }
    }
    pub fn scope(&self) -> Option<&S::Scope> {
        self.original.scope()
    }

    fn selection(&self) -> (&S, RecipePurpose) {
        match &self.original.approval {
            SourceProfileApproval::Measured(receipt) => (&receipt.selector, receipt.purpose),
            // A question names what it is about, and the schedule doesn't.
            SourceProfileApproval::Builtin { policy, scope: None } => (&policy.selector, RecipePurpose::Baseline),
            SourceProfileApproval::Builtin { policy, scope: Some(_) } => {
                (&policy.selector, RecipePurpose::Investigation)
            }
        }
    }

    pub fn selector(&self) -> S {
        self.selection().0.clone()
    }

    pub fn matches_recipe(&self, recipe: &RecipeDescriptor<S, S::Scope, S::Work>) -> bool {
        self.original.budget.intersection(&recipe.budget) == self.original.budget
            && match &self.original.approval {
                SourceProfileApproval::Measured(receipt) => recipe.admits_measured(receipt),
                SourceProfileApproval::Builtin { policy, .. } => recipe.admits_builtin(policy),
            }
    }

    pub fn matches_request(&self, request: &S::Request) -> bool {
        if !self.approval_is_active() || S::validated_budget(request) != Some(&self.original.budget) {
            return false;
        }
        let (selector, purpose) = self.selection();
        let Some(subject) = selector.selected_subject(request) else { return false };
        S::accepts_native_selection(request, purpose, self.scope())
            && match self.scope() {
                Some(scope) => &scope.subject() == subject,
                None => matches!(subject, CollectionSubject::Database | CollectionSubject::Shared { .. }),
            }
    }

    pub fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        self.original.matches_native_context(context)
    }

    /// The driver and host share this exact binding and its terminal refusal.
    pub fn open_guard(&self, request: &S::Request) -> Result<NativeProfileGuard> {
        if !self.matches_request(request) {
            return Err(changed());
        }
        Ok(NativeProfileGuard::new(self.original.clone()))
    }
}

impl<S: ProfileSelection> OriginalProfile<S> {
    fn scope(&self) -> Option<&S::Scope> {
        match &self.approval {
            SourceProfileApproval::Measured(receipt) => Some(&receipt.scope),
            SourceProfileApproval::Builtin { scope, .. } => scope.as_deref(),
        }
    }
}

impl<S: ProfileSelection> NativeProfileApproval for OriginalProfile<S> {
    /// Observed retirement is permanent for this original profile and all its clones. A later approval needs a
    /// new admitted profile; a callback returning true cannot revive a retired source lifetime.
    /// Liveness is necessary, not authority. Only the selected registration plus authenticated issued original
    /// may supply this check; a caller-created callback or structurally valid receipt grants no permission.
    fn approval_is_active(&self) -> bool {
        if self.retired.load(Ordering::Acquire) {
            return false;
        }
        if !(self.check_approval)() {
            self.retired.store(true, Ordering::Release);
        }
        !self.retired.load(Ordering::Acquire)
    }
    /// The other part, the role and the held connection prove that one run of one server answers all of the read, and the
    /// guard holds it to them. An instance always needs both parts, because its reads come from many connections. A pool
    /// can be read by its name.
    fn spares_hidden_part(&self, context: &NativeReadContext) -> bool {
        let is_one_server = match &context.target {
            CollectionTarget::Database(database) => {
                context.database_writable.is_some() == S::servers_have_role(&database.engine)
            }
            CollectionTarget::Shared(owner) => {
                context.database_writable.is_none() && serves_shared(owner, &context.partition)
            }
            CollectionTarget::ConfiguredConnection(_) => false,
        };
        is_one_server
            && context.partition.hidden_part().is_some()
            && self.approval_is_active()
            && context.is_valid()
            && match self.scope() {
                None => true,
                // Given for one run of a server, it doesn't hold for a run that says less about itself.
                Some(RecipeCostScope::Activity(scope)) => is_run_of(scope, context),
                // The question itself says what its answer has to show instead of the start.
                Some(RecipeCostScope::NativeRead(scope)) => scope.is_place_of(context),
                Some(RecipeCostScope::SharedResource { .. } | RecipeCostScope::RecordedExecution(_)) => false,
            }
    }

    /// The first actual local member/role is frozen by NativeProfileGuard. A policy supplies no native incarnation.
    fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        if !self.approval_is_active() || !context.is_valid() || !context.partition.is_qualified() {
            return false;
        }
        match &self.approval {
            SourceProfileApproval::Measured(receipt) => match &receipt.scope {
                RecipeCostScope::NativeRead(scope) => scope.is_place_of(context),
                RecipeCostScope::SharedResource { target, partition, .. } => {
                    context.target == CollectionTarget::Shared(target.clone()) && context.partition == *partition
                }
                RecipeCostScope::Activity(_) | RecipeCostScope::RecordedExecution(_) => false,
            },
            SourceProfileApproval::Builtin { scope, .. } => match scope.as_deref() {
                Some(RecipeCostScope::RecordedExecution(_)) => false,
                Some(RecipeCostScope::Activity(scope)) => serves_poll(scope, context),
                Some(RecipeCostScope::NativeRead(scope)) => scope.is_place_of(context),
                Some(RecipeCostScope::SharedResource { target, partition, .. }) => {
                    context.has_qualified_local_owner()
                        && context.database_writable.is_none()
                        && context.target == CollectionTarget::Shared(target.clone())
                        && context.partition == *partition
                }
                None => match &context.target {
                    CollectionTarget::Database(database) => {
                        (context.has_qualified_local_owner() && context.database_writable.is_some())
                            || context.names_its_server(S::servers_have_role(&database.engine))
                            || (context.partition == SourcePartition::Target
                                && context.database_writable == Some(true)
                                && database.incarnation.is_some())
                    }
                    CollectionTarget::Shared(owner) => {
                        context.database_writable.is_none() && serves_shared(owner, &context.partition)
                    }
                    CollectionTarget::ConfiguredConnection(_) => false,
                },
            },
        }
    }
}

/// Whether a follow-up reaches what the poll saw: the same database or the same server, in the same run. A database says
/// whether it takes writes. A server has databases of both kinds, so nobody knows that of it.
fn serves_poll<Source>(scope: &DiagnosticScope<Source>, context: &NativeReadContext) -> bool {
    let is_answering = match &context.target {
        CollectionTarget::Database(_) => context.database_writable.is_some(),
        CollectionTarget::Shared(server) => {
            server.kind == SharedResourceKind::Instance
                && context.database_writable.is_none()
                && serves_shared(server, &context.partition)
        }
        CollectionTarget::ConfiguredConnection(_) => false,
    };
    is_answering && context.has_qualified_local_owner() && is_run_of(scope, context)
}

/// Whether the server answers that the case is about, in the same run.
fn is_run_of<Source>(scope: &DiagnosticScope<Source>, context: &NativeReadContext) -> bool {
    context.target == scope.target
        && context.partition == scope.partition
        && context.partition.native_epoch() == scope.native_epoch.as_deref()
}

/// A server is always read in one of its processes. A pool can also be read by name, when the login may not see the
/// process that serves it.
fn serves_shared(owner: &SharedResourceIdentity, partition: &SourcePartition) -> bool {
    match owner.kind {
        SharedResourceKind::Instance => partition.epoch_for_member(owner).is_some(),
        SharedResourceKind::Pool => *partition == SourcePartition::Target || partition.member() == Some(owner),
        SharedResourceKind::Node | SharedResourceKind::Cluster => false,
    }
}

impl<S: ProfileSelection> std::fmt::Debug for SourceProfileAdmission<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SourceProfileAdmission")
            .field("retired", &self.original.retired.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{serves_poll, serves_shared};
    use culprit_model::{
        DatabaseIdentity, EngineId, MeasurementScope, NativeIdentity, identity::SharedResourceIdentity,
        identity::SharedResourceKind,
    };
    use culprit_protocol::{
        CollectionTarget, NativeReadContext, SourcePartition,
        activity::ActivityPopulation,
        diagnostic_scope::{DiagnosticPopulation, DiagnosticScope},
    };

    fn owner(kind: SharedResourceKind) -> SharedResourceIdentity {
        SharedResourceIdentity {
            engine: EngineId::from_static("fixture"),
            kind,
            namespace: NativeIdentity::new("server"),
            native: NativeIdentity::new("resource"),
        }
    }

    #[test]
    fn a_pool_is_read_by_name_or_in_its_own_process_and_a_server_only_in_a_process() {
        let process = |kind| SourcePartition::InstanceLocal { member: Some(owner(kind)), epoch: Some("start".into()) };
        let hides_its_start = |kind| SourcePartition::InstanceLocal { member: Some(owner(kind)), epoch: None };
        let (pool, server) = (SharedResourceKind::Pool, SharedResourceKind::Instance);
        for (kind, partition, allowed) in [
            (pool, SourcePartition::Target, true),
            (pool, process(pool), true),
            (pool, hides_its_start(pool), true),
            (pool, process(server), false),
            (server, hides_its_start(server), false),
            (server, process(server), true),
            (server, SourcePartition::Target, false),
            (SharedResourceKind::Node, process(SharedResourceKind::Node), false),
        ] {
            assert_eq!(serves_shared(&owner(kind), &partition), allowed, "{kind:?} {partition:?}");
        }
    }

    #[test]
    fn a_followup_reaches_the_same_run_of_what_the_poll_saw_and_only_a_database_has_a_role() {
        let server = owner(SharedResourceKind::Instance);
        let another = SharedResourceIdentity { native: NativeIdentity::new("another"), ..server.clone() };
        let pool = owner(SharedResourceKind::Pool);
        let run = |member: &SharedResourceIdentity, start: Option<&str>| SourcePartition::InstanceLocal {
            member: Some(member.clone()),
            epoch: start.map(Into::into),
        };
        let everybody = |resource: &SharedResourceIdentity| CollectionTarget::Shared(resource.clone());
        let app = |name| DatabaseIdentity::server(EngineId::from_static("fixture"), name, "server", 1433, None);
        let app = |name| CollectionTarget::Database(app(name));
        // The poll and the follow-up see the same, except where a case says what was polled.
        let served = |polled: Option<(CollectionTarget, SourcePartition)>, target, partition, database_writable| {
            let at = String::from("2026-12-30T10:00:00Z");
            let context = NativeReadContext {
                target,
                partition,
                observed_from: at.clone(),
                observed_until: at,
                database_writable,
            };
            let (target, partition) = polled.unwrap_or_else(|| (context.target.clone(), context.partition.clone()));
            let scope = DiagnosticScope::<()> {
                native_epoch: partition.native_epoch().map(Into::into),
                target,
                partition,
                source: "sessions".into(),
                population: DiagnosticPopulation::Activity {
                    population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
                },
                measurement_scope: MeasurementScope::Server,
                only_writer: false,
                hidden_start: None,
            };
            serves_poll(&scope, &context)
        };
        let here = run(&server, Some("start"));
        for (what, polled, target, partition, writable, allowed) in [
            ("a server", None, everybody(&server), here.clone(), None, true),
            ("a server that hides its start", None, everybody(&server), run(&server, None), None, false),
            ("a server that nobody names", None, everybody(&server), SourcePartition::Target, None, false),
            ("the process of another server", None, everybody(&server), run(&another, Some("start")), None, false),
            (
                "a server that has restarted",
                Some((everybody(&server), run(&server, Some("earlier")))),
                everybody(&server),
                here.clone(),
                None,
                false,
            ),
            (
                "a server for a poll of one database",
                Some((app("app"), here.clone())),
                everybody(&server),
                here.clone(),
                None,
                false,
            ),
            ("a server that is said to take writes", None, everybody(&server), here.clone(), Some(true), false),
            ("a server that is said to take none", None, everybody(&server), here.clone(), Some(false), false),
            ("a pool by name", None, everybody(&pool), SourcePartition::Target, None, false),
            ("a pool in its own process", None, everybody(&pool), run(&pool, Some("start")), None, false),
            ("a database that takes writes", None, app("app"), here.clone(), Some(true), true),
            ("a replica of a database", None, app("app"), here.clone(), Some(false), true),
            ("a database without a role", None, app("app"), here.clone(), None, false),
            ("another database", Some((app("other"), here.clone())), app("app"), here.clone(), Some(true), false),
            (
                "a database for a poll of its server",
                Some((everybody(&server), here.clone())),
                app("app"),
                here,
                Some(true),
                false,
            ),
        ] {
            assert_eq!(served(polled, target, partition, writable), allowed, "{what}");
        }
    }
}
