//! Validate native qualification and bind one immutable question to an eligible episode.
use super::{
    CollectionBudget, ComponentVersion, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticSharedOwner, RecipeCostScope, RecipeDescriptor, RecipeExecutionAdmission, Result,
    SourceReadExecutionScope, SourceReadFocus, invalid,
};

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
        // An incident that outlived a restart keeps the scope of the run that opened it. The question goes to the run whose
        // poll it starts from, and `matches_episode` decides whether that one can be asked.
        let scope = match focus.activity_participant() {
            Some(asked) => {
                let hidden = episode.hidden_run.as_ref().map(|run| &run.answer);
                episode.scope.in_the_run_of(asked, hidden)
            }
            None => episode.scope.clone(),
        };
        let scope = RecipeCostScope::from_diagnostic(&scope, &recipe.selector);
        let qualification = RecipeExecutionAdmission::for_scope(recipe, scope, caller_budget)?;
        Self::admitted(episode, recipe, focus, None, qualification, component, caller_budget)
    }

    /// Native execution approval is independent of the logical compilation dataset namespace. The caller
    /// authenticates the original basis and selected registration's cost artifact before any live work.
    /// The question is about what the newest report of the trouble showed. So an answer of a server that hides its start has
    /// to be from the run of that report.
    pub fn new_source_read(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: SourceReadFocus,
        execution: impl Into<SourceReadExecutionScope>,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let before = episode.source_reads.get_focus(&focus).and_then(|stage| stage.unproven_try());
        let scope = RecipeCostScope::NativeRead(execution.into().since(&episode.last_seen_at, before));
        let qualification = RecipeExecutionAdmission::for_scope(recipe, scope, caller_budget)?;
        Self::admitted(
            episode,
            recipe,
            DiagnosticFocus::SourceRead { focus: Box::new(focus) },
            None,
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
        let qualification =
            RecipeExecutionAdmission::for_scope(recipe, RecipeCostScope::from_shared(owner.source)?, caller_budget)?;
        let intent = Self::admitted(
            episode,
            recipe,
            focus,
            Some(Box::new(owner.reference.clone())),
            qualification,
            component,
            caller_budget,
        )?;
        if !intent.matches_shared_owner(owner.source, owner.row) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(intent)
    }

    fn admitted(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: DiagnosticFocus,
        shared_owner: Option<Box<culprit_protocol::DiagnosticEvidenceRef>>,
        qualification: RecipeExecutionAdmission,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let intent = Self {
            episode_id: episode.id.clone(),
            episode_revision: episode.revision,
            focus,
            shared_owner,
            qualification,
        };
        if !intent.matches_admission(episode, recipe, component, caller_budget) {
            return Err(culprit_model::locate_error!(invalid()));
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
            && self.qualification.budget().fits_within(caller_budget)
    }
}
