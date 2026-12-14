//! An admitted profile has one approval lifetime. Each opened reader binds its own native connection.
use super::{NativeProfileApproval, NativeProfileGuard, changed};
use culprit_model::{Result, error_detail::CollectionStop, identity::SharedResourceKind, valid_digest};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, RecipePurpose, SourcePartition,
    recipes::{
        BuiltinRecipeSafety, RecipeCostReceipt, RecipeCostScope, RecipeDescriptor, RecipeDiagnostic, RecipeSelection,
    },
    source_read::SharedReadAuthority,
};
use serde::Serialize;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// The host supplies the installed native selection. Authority, budget and lifetime stay with the reader.
pub trait ProfileSelection:
    RecipeSelection<Scope = RecipeCostScope<Self::Diagnostic, Self::Shared>, Work: Send + Sync + 'static>
    + Send
    + Sync
    + 'static
{
    type Diagnostic: RecipeDiagnostic<Selector = Self> + Send + Sync + 'static;
    type Shared: SharedReadAuthority + Serialize + Clone + Send + Sync + 'static;

    fn validated_budget(request: &Self::Request) -> Option<&CollectionBudget>;
    fn accepts_native_selection(request: &Self::Request, purpose: RecipePurpose, scope: Option<&Self::Scope>) -> bool;
}

/// A structural request for one approved source profile, independent of any episode or affected request.
/// It is deliberately not serializable or constructible by deserializing configuration. The selected provider
/// registration still authenticates the installed original approval before native construction and must bind
/// this expectation inside the existing native reader before its source work, including the final recheck.
#[derive(Clone)]
pub struct SourceProfileAdmission<S: ProfileSelection> {
    original: Arc<OriginalProfile<S>>,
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
            || match policy.purpose {
                RecipePurpose::Baseline => scope.is_some(),
                RecipePurpose::Investigation => {
                    !scope.as_ref().is_some_and(|scope| policy.matches_execution_scope(scope))
                }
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
        Self { original: Arc::new(original) }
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
        match &self.original.approval {
            SourceProfileApproval::Measured(receipt) => Some(&receipt.scope),
            SourceProfileApproval::Builtin { scope, .. } => scope.as_deref(),
        }
    }

    fn selection(&self) -> (&S, RecipePurpose) {
        match &self.original.approval {
            SourceProfileApproval::Measured(receipt) => (&receipt.selector, receipt.purpose),
            SourceProfileApproval::Builtin { policy, .. } => (&policy.selector, policy.purpose),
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
    /// The first actual local member/role is frozen by NativeProfileGuard. A policy supplies no native incarnation.
    fn matches_native_context(&self, context: &NativeReadContext) -> bool {
        if !self.approval_is_active() || !context.is_valid() || !context.partition.is_qualified() {
            return false;
        }
        match &self.approval {
            SourceProfileApproval::Measured(receipt) => match &receipt.scope {
                RecipeCostScope::NativeRead(scope) => scope.matches_context(context),
                RecipeCostScope::SharedResource { target, partition, .. } => {
                    context.target == CollectionTarget::Shared(target.clone()) && context.partition == *partition
                }
                RecipeCostScope::Activity(_) | RecipeCostScope::RecordedExecution(_) => false,
            },
            SourceProfileApproval::Builtin { scope, .. } => match scope.as_deref() {
                Some(RecipeCostScope::RecordedExecution(_)) => false,
                Some(RecipeCostScope::Activity(scope)) => {
                    context.has_qualified_local_owner()
                        && context.database_writable.is_some()
                        && context.target == scope.target
                        && context.partition == scope.partition
                        && context.partition.native_epoch() == scope.native_epoch.as_deref()
                }
                Some(RecipeCostScope::NativeRead(scope)) => scope.matches_context(context),
                Some(RecipeCostScope::SharedResource { target, partition, .. }) => {
                    context.has_qualified_local_owner()
                        && context.database_writable.is_none()
                        && context.target == CollectionTarget::Shared(target.clone())
                        && context.partition == *partition
                }
                None => match &context.target {
                    CollectionTarget::Database(database) => {
                        (context.has_qualified_local_owner() && context.database_writable.is_some())
                            || (context.partition == SourcePartition::Target
                                && context.database_writable == Some(true)
                                && database.incarnation.is_some())
                    }
                    CollectionTarget::Shared(owner) => {
                        context.database_writable.is_none()
                            && match owner.kind {
                                SharedResourceKind::Instance => context.partition.epoch_for_member(owner).is_some(),
                                SharedResourceKind::Pool => context.partition == SourcePartition::Target,
                                _ => false,
                            }
                    }
                    CollectionTarget::ConfiguredConnection(_) => false,
                },
            },
        }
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
