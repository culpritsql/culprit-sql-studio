//! A measured receipt is tied to both its original resource and settled client work.
use super::{RecipeAccounting, RecipeDescriptor, RecipeSelection};
use crate::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, RecipePurpose, valid_key};
use culprit_model::{ComponentVersion, OriginalDigest, Result, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Approval issued by the selected source registration for one measured native context and exact tested budget.
/// Before native admission, the caller must authenticate `evidence` and run that registration's pure verifier
/// against the recovered native artifact. Client read metrics alone establish neither native cost nor safety.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct RecipeCostReceipt<S, Scope, Work> {
    pub recipe_id: String,
    pub recipe_version: u32,
    /// Qualification names source work; an incident is required only by an investigation intent.
    pub purpose: RecipePurpose,
    pub selector: S,
    pub scope: Scope,
    /// Exact native-reader/qualification authority identity supplied by the selected registration.
    pub component: ComponentVersion,
    pub tested_budget: CollectionBudget,
    /// An independently authenticated native-cost artifact, interpreted only by that source's pure verifier.
    pub evidence: DiagnosticEvidenceRef,
    /// Successful, settled client accounting for that experiment; it is not a native CPU/I/O measurement.
    pub read_metrics: Work,
}

impl<S: RecipeSelection> RecipeCostReceipt<S, S::Scope, S::Work> {
    /// Structural eligibility alone cannot authenticate a native cost artifact.
    fn qualified_subject(&self) -> Option<CollectionSubject> {
        if !valid_key(&self.recipe_id)
            || self.recipe_version == 0
            || !self.selector.valid_selector()
            || !self.component.identifies_build()
            || !self.evidence.is_valid()
            || !self.read_metrics.settled_within(&self.tested_budget)
        {
            return None;
        }
        self.selector.measured_subject(self.purpose, &self.scope)
    }

    pub fn is_valid(&self) -> bool {
        self.qualified_subject().is_some()
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        crate::capture_id(&("recipe-cost-receipt-v2", self))
    }

    /// Covers the digests of the measurement too, so a receipt whose measurement was exchanged has another proof.
    pub fn proof(&self) -> Result<OriginalDigest> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        crate::capture_digest(&("recipe-cost-receipt-v2", self)).map(Into::into)
    }

    pub fn matches_recipe(&self, recipe: &RecipeDescriptor<S, S::Scope, S::Work>) -> bool {
        self.recipe_id == recipe.id
            && self.recipe_version == recipe.version
            && recipe.purpose.serves(self.purpose)
            && recipe.selector == self.selector
            && self.tested_budget.fits_within(&recipe.budget)
            && self.qualified_subject().is_some_and(|subject| recipe.subjects.iter().any(|item| item.accepts(&subject)))
    }
}
