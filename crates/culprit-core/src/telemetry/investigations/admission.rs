//! Validate native qualification and bind one immutable question to an eligible episode.
use super::{
    CollectionBudget, ComponentVersion, DiagnosticEpisode, DiagnosticExecutionBinding, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticSharedOwner, NativeReadSettlement, ReadWorkMetrics, RecipeCostReceipt,
    RecipeCostScope, RecipeDescriptor, RecipeExecutionAdmission, RecipePurpose, RecipeSelector, Result,
    SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion, hash, invalid, valid_key,
};

impl RecipeCostReceipt {
    /// Validate bounded identity and accounting only. This does not authenticate or approve the native artifact.
    pub fn is_valid(&self) -> bool {
        valid_key(&self.recipe_id)
            && self.recipe_version > 0
            && self.selector.is_valid()
            && match self.purpose {
                RecipePurpose::Baseline => {
                    matches!(&self.scope, RecipeCostScope::NativeRead(_) | RecipeCostScope::SharedResource { .. })
                        && matches!(&self.selector,
                            RecipeSelector::Collection(collection) if !collection.is_local_output())
                }
                RecipePurpose::Investigation => self.investigation_selector_is_valid(),
            }
            && self.scope.is_valid()
            && self.scope.native_epoch().is_some()
            && self.scope.partition().is_qualified()
            && qualification_component_is_valid(&self.component)
            && self.tested_budget.validate().is_ok()
            && self.evidence.is_valid()
            && settled_accounting(&self.read_metrics, &self.tested_budget)
    }

    fn investigation_selector_is_valid(&self) -> bool {
        match (&self.scope, &self.selector) {
            (RecipeCostScope::NativeRead(_), selector) => {
                SourceReadQuestion::all().any(|question| *selector == question.selector())
            }
            (_, RecipeSelector::Focused(kind)) => kind.allows_cost_receipt(),
            _ => false,
        }
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("recipe-cost-receipt-v2", self))
    }

    /// Check the declared context of the focused investigation without granting authority or live admission.
    pub fn matches_recipe(&self, recipe: &RecipeDescriptor) -> bool {
        self.is_valid()
            && self.recipe_id == recipe.id
            && self.recipe_version == recipe.version
            && recipe.purpose == self.purpose
            && recipe.selector == self.selector
            && recipe.subjects.iter().any(|subject| subject.accepts(&self.scope.subject()))
            && within(&self.tested_budget, &recipe.budget)
    }
}

impl DiagnosticInvestigationIntent {
    /// Assemble a structurally related question. The caller still owns parent/cost authentication, the selected
    /// source's pure verifier, durable scheduling and every live native admission/cancellation guard.
    pub fn new(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: DiagnosticFocus,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let qualification = RecipeExecutionAdmission::for_recipe(recipe, &episode.scope, caller_budget)?;
        Self::admitted(
            episode,
            recipe,
            focus,
            DiagnosticExecutionBinding::Database,
            qualification,
            component,
            caller_budget,
        )
    }

    /// Native execution approval is independent of the logical compilation dataset namespace. The caller
    /// authenticates the original basis and selected registration's cost artifact before any live work.
    pub fn new_source_read(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: SourceReadFocus,
        execution: impl Into<SourceReadExecutionScope>,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let execution = execution.into();
        let qualification = RecipeExecutionAdmission::for_source_read(recipe, &execution, caller_budget)?;
        Self::admitted(
            episode,
            recipe,
            DiagnosticFocus::SourceRead { focus: Box::new(focus) },
            DiagnosticExecutionBinding::NativeRead { execution: Box::new(execution) },
            qualification,
            component,
            caller_budget,
        )
    }

    /// The caller authenticates the positive shared owner through the same outbox/recovery proof path as the parent.
    pub fn new_shared(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: DiagnosticFocus,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
        owner: DiagnosticSharedOwner<'_>,
    ) -> Result<Self> {
        let qualification = RecipeExecutionAdmission::for_shared(recipe, owner.source, caller_budget)?;
        let intent = Self::admitted(
            episode,
            recipe,
            focus,
            DiagnosticExecutionBinding::Shared { owner: Box::new(owner.reference.clone()) },
            qualification,
            component,
            caller_budget,
        )?;
        if !intent.matches_shared_owner(owner.source, owner.row) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(intent)
    }

    fn admitted(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: DiagnosticFocus,
        execution: DiagnosticExecutionBinding,
        qualification: RecipeExecutionAdmission,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let intent = Self {
            episode_id: episode.id.clone(),
            episode_revision: episode.revision.clone(),
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version,
            focus,
            execution,
            budget: qualification.budget().clone(),
            qualification,
        };
        if !intent.matches_admission(episode, recipe, component, caller_budget) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(intent)
    }

    /// Revalidate the immutable question against current, authenticated context. A newer same-episode revision
    /// may still owe this analysis, including after recovery; rollback, replacement and terminal analysis fail.
    /// A true result still requires the selected registration's native-cost verifier and live admission guards.
    pub fn matches_admission(
        &self,
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> bool {
        self.is_valid()
            && self.matches_episode(episode)
            && episode.needs_question(&self.focus)
            && recipe.is_valid()
            && self.qualification.matches_recipe(recipe)
            && recipe.admission.matches_component(component)
            && *component == *self.qualification.component()
            && within(&self.budget, caller_budget)
    }
}

/// A package version alone cannot identify native reader changes across private builds.
pub fn qualification_component_is_valid(component: &ComponentVersion) -> bool {
    valid_key(&component.component)
        && component.version.as_deref().is_some_and(valid_key)
        && component.revision.as_deref().is_some_and(valid_key)
}

fn settled_accounting(metrics: &ReadWorkMetrics, budget: &CollectionBudget) -> bool {
    if !metrics.is_valid()
        || metrics.active_tasks != 0
        || metrics.native_session_work.as_ref().is_some_and(|work| work.settlement() != NativeReadSettlement::Quiescent)
        || metrics.untracked_tasks != 0
        || metrics.templates.is_empty()
        || metrics.templates.iter().any(|metric| metric.completed_tasks == 0 || metric.failures != 0)
    {
        return false;
    }
    let totals = metrics.templates.iter().try_fold((0u64, 0u64), |(queries, bytes), metric| {
        Some((
            queries.checked_add(u64::from(metric.completed_tasks))?,
            bytes.checked_add(metric.charged_value_bytes.parse::<u64>().ok()?)?,
        ))
    });
    totals.is_some_and(|(queries, bytes)| {
        queries <= u64::from(budget.max_queries) && bytes <= u64::from(budget.total_bytes)
    })
}

fn within(budget: &CollectionBudget, ceiling: &CollectionBudget) -> bool {
    budget.validate().is_ok() && ceiling.validate().is_ok() && budget.intersection(ceiling) == *budget
}
