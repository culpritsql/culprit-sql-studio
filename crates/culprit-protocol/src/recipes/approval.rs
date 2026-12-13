//! The template fingerprint binds built-in safety to one exact declared read.
use super::{RecipeAdmission, RecipeDescriptor, RecipeSelection};
use crate::{CollectionBudget, RecipePurpose, valid_key};
use culprit_model::{Result, error_detail::CollectionStop, plan::digest, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Structural policy identity only. The selected trusted registration must compare the exact source policy;
/// deserializing these fields, choosing a small budget or recognizing a provider name grants no admission.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct BuiltinRecipeSafety<S> {
    pub id: String,
    pub version: u32,
    pub recipe_id: String,
    pub recipe_version: u32,
    pub purpose: RecipePurpose,
    pub selector: S,
    pub component: culprit_model::ComponentVersion,
    pub templates_sha256: String,
    pub budget: CollectionBudget,
}
impl<S: RecipeSelection> BuiltinRecipeSafety<S> {
    /// Bind the native fingerprint to the exact public declaration. The native owner decides
    /// which reads have a bounded profile and which product versions the policy covers.
    pub fn for_recipe(
        recipe: &RecipeDescriptor<S, S::Scope, S::Work>,
        id: String,
        version: u32,
        component: culprit_model::ComponentVersion,
        templates_sha256: String,
    ) -> Self {
        Self {
            id,
            version,
            component,
            templates_sha256,
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version,
            purpose: recipe.purpose,
            selector: recipe.selector.clone(),
            budget: recipe.budget.clone(),
        }
    }

    /// The exact compiled template fingerprint binds a built-in reader even when its build has no Git revision.
    /// Target-bound measured receipts retain their separate, stricter component requirement.
    pub fn component_is_valid(component: &culprit_model::ComponentVersion) -> bool {
        valid_key(&component.component)
            && component.version.as_deref().is_some_and(valid_key)
            && component.revision.as_deref().is_none_or(valid_key)
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.id)
            && self.version > 0
            && valid_key(&self.recipe_id)
            && self.recipe_version > 0
            && Self::component_is_valid(&self.component)
            && valid_digest(&self.templates_sha256)
            && self.selector.valid_selector()
            && self.budget.validate().is_ok()
            && self.selector.permits_policy(self.purpose)
    }

    /// The caller still authenticates the selected registration and the original source.
    pub fn matches_execution_scope(&self, scope: &S::Scope) -> bool {
        self.is_valid() && self.purpose == RecipePurpose::Investigation && self.selector.accepts_execution(scope)
    }

    pub fn matches_recipe(&self, recipe: &RecipeDescriptor<S, S::Scope, S::Work>) -> bool {
        self.is_valid()
            && self.recipe_id == recipe.id
            && self.recipe_version == recipe.version
            && self.purpose == recipe.purpose
            && self.selector == recipe.selector
            && self.budget == recipe.budget
    }

    /// Authorize exactly the policy published by the selected registration.
    pub fn is_registered_in(&self, catalog: &[RecipeDescriptor<S, S::Scope, S::Work>]) -> bool {
        catalog.iter().any(|recipe| {
            self.matches_recipe(recipe)
                && matches!(&recipe.admission, RecipeAdmission::BuiltinSafety(expected) if expected.as_ref() == self)
        })
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(&("builtin-recipe-safety-v1", self))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[cfg(test)]
mod tests {
    use crate::declared_read_fingerprint;

    #[test]
    fn declared_fingerprint_binds_driver_versions_settings_and_statement_boundaries() {
        let drivers = [("driver", "1.0")];
        let settings = [("readonly", "1")];
        let statements = ["select 1", "select 2"];
        let hash = declared_read_fingerprint(&drivers, &settings, statements);
        let prepared = statements.map(str::to_owned);
        assert_eq!(hash, declared_read_fingerprint(&drivers, &settings, prepared.iter().map(String::as_str)));
        assert_ne!(hash, declared_read_fingerprint(&[("driver", "1.1")], &settings, statements));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &[("readonly", "0")], statements));
        assert_ne!(hash, declared_read_fingerprint(&[drivers[0], settings[0]], &[], statements));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &settings, ["select 2", "select 1"]));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &settings, ["select 1select 2"]));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &settings, ["select 1", "select 2", ""]));
    }
}
