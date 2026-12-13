//! An approved investigation uses either the registered built-in policy or the exact measured receipt.
use super::{BuiltinRecipeSafety, RecipeAdmission, RecipeCostReceipt, RecipeDescriptor, RecipeSelection};
use crate::{CollectionBudget, DiagnosticEvidenceRef, RecipePurpose};
use culprit_model::{Result, error_detail::CollectionStop, plan::digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native measurements and built-in safety are deliberately different authorities. A built-in question carries
/// its exact authenticated ORIGINAL scope; its policy does not contain or invent a portable native epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum RecipeExecutionAdmission<S, Scope, Work> {
    Measured { receipt: Box<RecipeCostReceipt<S, Scope, Work>> },
    BuiltinSafety { policy: Box<BuiltinRecipeSafety<S>>, scope: Box<Scope>, budget: CollectionBudget },
}
impl<S, Scope, Work> From<RecipeCostReceipt<S, Scope, Work>> for RecipeExecutionAdmission<S, Scope, Work> {
    fn from(receipt: RecipeCostReceipt<S, Scope, Work>) -> Self {
        Self::Measured { receipt: Box::new(receipt) }
    }
}

impl<S: RecipeSelection> RecipeExecutionAdmission<S, S::Scope, S::Work> {
    /// Bind the evidence to the exact requested scope before producing any execution authority.
    pub fn for_scope(
        recipe: &RecipeDescriptor<S, S::Scope, S::Work>,
        scope: S::Scope,
        caller: &CollectionBudget,
    ) -> Result<Self> {
        if recipe.purpose != RecipePurpose::Investigation || !recipe.is_valid() || caller.validate().is_err() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        match &recipe.admission {
            RecipeAdmission::Measured(receipt)
                if receipt.scope == scope && receipt.tested_budget.fits_within(caller) =>
            {
                Ok(Self::Measured { receipt: receipt.clone() })
            }
            RecipeAdmission::BuiltinSafety(policy) if policy.matches_execution_scope(&scope) => {
                let budget = policy.budget.intersection(caller);
                budget.validate()?;
                Ok(Self::BuiltinSafety { policy: policy.clone(), scope: Box::new(scope), budget })
            }
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Measured { receipt } => receipt.is_valid(),
            Self::BuiltinSafety { policy, scope, budget } => {
                budget.validate().is_ok()
                    && budget.intersection(&policy.budget) == *budget
                    && policy.matches_execution_scope(scope)
            }
        }
    }
    pub fn matches_recipe(&self, recipe: &RecipeDescriptor<S, S::Scope, S::Work>) -> bool {
        match (self, &recipe.admission) {
            (Self::Measured { receipt }, RecipeAdmission::Measured(selected)) => {
                receipt.matches_recipe(recipe)
                    && receipt.key().is_ok_and(|key| selected.key().is_ok_and(|selected| key == selected))
            }
            (Self::BuiltinSafety { policy, .. }, RecipeAdmission::BuiltinSafety(selected)) => {
                policy == selected && policy.matches_recipe(recipe)
            }
            _ => false,
        }
    }
    pub fn measured(&self) -> Option<&RecipeCostReceipt<S, S::Scope, S::Work>> {
        match self {
            Self::Measured { receipt } => Some(receipt),
            Self::BuiltinSafety { .. } => None,
        }
    }
    pub fn measured_mut(&mut self) -> Option<&mut RecipeCostReceipt<S, S::Scope, S::Work>> {
        match self {
            Self::Measured { receipt } => Some(receipt),
            Self::BuiltinSafety { .. } => None,
        }
    }
    pub fn scope(&self) -> &S::Scope {
        match self {
            Self::Measured { receipt } => &receipt.scope,
            Self::BuiltinSafety { scope, .. } => scope,
        }
    }
    pub fn component(&self) -> &culprit_model::ComponentVersion {
        match self {
            Self::Measured { receipt } => &receipt.component,
            Self::BuiltinSafety { policy, .. } => &policy.component,
        }
    }
    pub fn budget(&self) -> &CollectionBudget {
        match self {
            Self::Measured { receipt } => &receipt.tested_budget,
            Self::BuiltinSafety { budget, .. } => budget,
        }
    }
    pub fn purpose(&self) -> RecipePurpose {
        match self {
            Self::Measured { receipt } => receipt.purpose,
            Self::BuiltinSafety { policy, .. } => policy.purpose,
        }
    }
    pub fn selector(&self) -> S {
        match self {
            Self::Measured { receipt } => receipt.selector.clone(),
            Self::BuiltinSafety { policy, .. } => policy.selector.clone(),
        }
    }
    pub fn recipe_id(&self) -> &str {
        match self {
            Self::Measured { receipt } => &receipt.recipe_id,
            Self::BuiltinSafety { policy, .. } => &policy.recipe_id,
        }
    }
    pub fn recipe_version(&self) -> u32 {
        match self {
            Self::Measured { receipt } => receipt.recipe_version,
            Self::BuiltinSafety { policy, .. } => policy.recipe_version,
        }
    }
    pub fn cost_evidence(&self) -> Option<&DiagnosticEvidenceRef> {
        self.measured().map(|receipt| &receipt.evidence)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        match self {
            Self::Measured { receipt } => receipt.key(),
            Self::BuiltinSafety { .. } => serde_json::to_vec(&("builtin-execution-admission-v1", self))
                .map(|bytes| digest(&bytes))
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}
